extern crate alloc;

use alloc::vec::Vec;

use crate::{
    capability::CapabilityReport,
    environment::PlacementEnvironment,
    error::{Error, ErrorKind, Result},
    target::Target,
};

const NANOS_PER_SECOND: u128 = 1_000_000_000;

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
    pub const fn bytes_per_query(&self) -> u64 {
        self.input_bytes_per_query
            .saturating_add(self.output_bytes_per_query)
    }
}

/// Transfer registration and bandwidth costs.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct TransferCost {
    /// One-time registration/connection time.
    pub setup_ns: u64,
    /// Sustained transfer rate. `None` requires a zero-byte workload.
    pub bandwidth_bytes_per_second: Option<u64>,
    /// Per-query transport latency independent of payload size.
    pub latency_ns_per_query: u64,
}

impl TransferCost {
    /// A target that does not transfer data.
    pub const LOCAL: Self = Self {
        setup_ns: 0,
        bandwidth_bytes_per_second: None,
        latency_ns_per_query: 0,
    };

    fn evaluate(&self, workload: Workload) -> Result<u128> {
        let query_latency = u128::from(workload.queries)
            .checked_mul(u128::from(self.latency_ns_per_query))
            .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
        let bytes = u128::from(workload.bytes_per_query())
            .checked_mul(u128::from(workload.queries))
            .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
        let payload = match (bytes, self.bandwidth_bytes_per_second) {
            (0, _) => 0,
            (_, Some(bandwidth)) if bandwidth != 0 => ceil_div(
                bytes
                    .checked_mul(NANOS_PER_SECOND)
                    .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?,
                u128::from(bandwidth),
            )?,
            _ => return Err(Error::new(ErrorKind::InvalidMemory)),
        };
        u128::from(self.setup_ns)
            .checked_add(query_latency)
            .and_then(|value| value.checked_add(payload))
            .ok_or(Error::new(ErrorKind::ArithmeticOverflow))
    }
}

/// Target execution costs.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ExecutionCost {
    /// One-time compile/load/registration time.
    pub setup_ns: u64,
    /// Execution time for one query.
    pub ns_per_query: u64,
}

impl ExecutionCost {
    fn evaluate(&self, queries: u64) -> Result<u128> {
        u128::from(queries)
            .checked_mul(u128::from(self.ns_per_query))
            .and_then(|value| value.checked_add(u128::from(self.setup_ns)))
            .ok_or(Error::new(ErrorKind::ArithmeticOverflow))
    }
}

/// A cost configuration for one target.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TargetCost {
    pub target: Target,
    pub transfer: TransferCost,
    pub execute: ExecutionCost,
}

impl TargetCost {
    /// Evaluates with the default [`PaperIndis2026`] equation.
    pub fn evaluate(&self, workload: Workload) -> Result<CostBreakdown> {
        PaperIndis2026.evaluate(self, workload)
    }

    fn evaluate_components(
        &self,
        workload: Workload,
        include_setup: bool,
    ) -> Result<CostBreakdown> {
        let transfer_ns = self.transfer.evaluate(workload)?;
        let execute_ns = self.execute.evaluate(workload.queries)?;
        let (transfer_ns, execute_ns) = if include_setup {
            (transfer_ns, execute_ns)
        } else {
            (
                transfer_ns.saturating_sub(u128::from(self.transfer.setup_ns)),
                execute_ns.saturating_sub(u128::from(self.execute.setup_ns)),
            )
        };
        let total_ns = transfer_ns
            .checked_add(execute_ns)
            .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
        Ok(CostBreakdown {
            transfer_ns,
            execute_ns,
            total_ns,
        })
    }
}

/// Exact, integer-nanosecond cost components.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct CostBreakdown {
    pub transfer_ns: u128,
    pub execute_ns: u128,
    pub total_ns: u128,
}

/// A replaceable placement-cost equation.
pub trait Cost {
    /// Evaluates one measured target for the supplied workload.
    fn evaluate(
        &self,
        target: &TargetCost,
        workload: Workload,
    ) -> Result<CostBreakdown>;
}

/// The default `paper-indis-2026` end-to-end elapsed-time equation.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct PaperIndis2026;

impl PaperIndis2026 {
    pub const NAME: &str = "paper-indis-2026";
}

impl Cost for PaperIndis2026 {
    #[inline]
    fn evaluate(
        &self,
        target: &TargetCost,
        workload: Workload,
    ) -> Result<CostBreakdown> {
        target.evaluate_components(workload, true)
    }
}

/// A warmed-up equation that excludes one-time setup from placement.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct SteadyState;

impl SteadyState {
    pub const NAME: &str = "steady-state";
}

impl Cost for SteadyState {
    #[inline]
    fn evaluate(
        &self,
        target: &TargetCost,
        workload: Workload,
    ) -> Result<CostBreakdown> {
        target.evaluate_components(workload, false)
    }
}

/// Cost equations selectable by `polytime` without constraining custom users.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum BuiltinCost {
    PaperIndis2026,
    SteadyState,
}

impl BuiltinCost {
    pub const DEFAULT_NAME: &str = PaperIndis2026::NAME;
    pub const NAMES: &[&str] = &[PaperIndis2026::NAME, SteadyState::NAME];

    /// Parses a stable CLI equation name.
    #[inline]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            PaperIndis2026::NAME => Some(Self::PaperIndis2026),
            SteadyState::NAME => Some(Self::SteadyState),
            _ => None,
        }
    }

    /// Returns the stable CLI equation name.
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PaperIndis2026 => PaperIndis2026::NAME,
            Self::SteadyState => SteadyState::NAME,
        }
    }
}

impl Cost for BuiltinCost {
    #[inline]
    fn evaluate(
        &self,
        target: &TargetCost,
        workload: Workload,
    ) -> Result<CostBreakdown> {
        match self {
            Self::PaperIndis2026 => PaperIndis2026.evaluate(target, workload),
            Self::SteadyState => SteadyState.evaluate(target, workload),
        }
    }
}

impl Default for BuiltinCost {
    #[inline]
    fn default() -> Self {
        Self::PaperIndis2026
    }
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

impl PaperCrossover {
    /// Returns the exact rational threshold `N* = S / (E_offload - L)`.
    ///
    /// `None` means the denominator is non-positive and offload never loses
    /// under the paper's zero-setup offload model.
    #[inline]
    pub const fn threshold(&self) -> Option<RationalThreshold> {
        if self.offload_elapsed_ns > self.sync_latency_ns {
            Some(RationalThreshold {
                numerator: self.sync_setup_ns,
                denominator: self.offload_elapsed_ns - self.sync_latency_ns,
            })
        } else {
            None
        }
    }

    /// Compares the paper's two direct costs for an integer query count.
    pub const fn compare(&self, queries: u64) -> PaperDecision {
        let sync = (self.sync_setup_ns as u128)
            + (queries as u128) * (self.sync_latency_ns as u128);
        let offload = (queries as u128) * (self.offload_elapsed_ns as u128);
        if offload < sync {
            PaperDecision::Offload
        } else if offload > sync {
            PaperDecision::Synchronous
        } else {
            PaperDecision::Equal
        }
    }
}

/// An exact, non-rounded crossover threshold.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct RationalThreshold {
    numerator: u64,
    denominator: u64,
}

impl RationalThreshold {
    /// Returns the positive denominator.
    #[inline]
    pub const fn denominator(&self) -> u64 {
        self.denominator
    }

    /// Returns the numerator.
    #[inline]
    pub const fn numerator(&self) -> u64 {
        self.numerator
    }

    /// Returns whether a query count is strictly below the threshold.
    #[inline]
    pub const fn contains_offload_win(&self, queries: u64) -> bool {
        (queries as u128) * (self.denominator as u128) < self.numerator as u128
    }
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
}

impl CostModel {
    /// Creates a model with a mandatory Wasm fallback.
    pub fn new(wasm: TargetCost) -> Result<Self> {
        if wasm.target != Target::Wasm {
            return Err(Error::new(ErrorKind::MissingTargetCost));
        }
        Ok(Self {
            costs: alloc::vec![wasm],
        })
    }

    /// Adds or replaces a target cost.
    pub fn insert(&mut self, cost: TargetCost) {
        if let Some(existing) = self
            .costs
            .iter_mut()
            .find(|existing| existing.target == cost.target)
        {
            *existing = cost;
        } else {
            self.costs.push(cost);
        }
        self.costs.sort_by(|lhs, rhs| lhs.target.cmp(&rhs.target));
    }

    /// Returns all configured target costs in deterministic target order.
    #[inline]
    pub fn targets(&self) -> &[TargetCost] {
        &self.costs
    }
}

/// A selected eligible target and its exact cost.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Placement {
    pub target: Target,
    pub cost: CostBreakdown,
    pub device: Option<alloc::string::String>,
    pub used_wasm_fallback: bool,
}

/// Selects the least-cost statically eligible target.
#[derive(Copy, Clone, Debug, Default)]
pub struct PlacementPlanner;

impl PlacementPlanner {
    /// Plans one function placement. Ineligible targets are never costed.
    pub fn plan(
        &self,
        report: &CapabilityReport,
        model: &CostModel,
        workload: Workload,
    ) -> Result<Placement> {
        self.plan_with_cost(report, model, workload, &PaperIndis2026)
    }

    /// Plans one placement with a caller-selected cost equation.
    pub fn plan_with_cost<C>(
        &self,
        report: &CapabilityReport,
        model: &CostModel,
        workload: Workload,
        cost: &C,
    ) -> Result<Placement>
    where
        C: Cost + ?Sized,
    {
        self.plan_with_environment_and_cost(
            report,
            model,
            workload,
            &PlacementEnvironment::local(),
            cost,
        )
    }

    /// Plans against protocol-neutral telemetry and a DRA-aware inventory.
    pub fn plan_with_environment(
        &self,
        report: &CapabilityReport,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
    ) -> Result<Placement> {
        self.plan_with_environment_and_cost(
            report,
            model,
            workload,
            environment,
            &PaperIndis2026,
        )
    }

    /// Plans against one environment with a caller-selected cost equation.
    pub fn plan_with_environment_and_cost<C>(
        &self,
        report: &CapabilityReport,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
        cost: &C,
    ) -> Result<Placement>
    where
        C: Cost + ?Sized,
    {
        let mut best: Option<(&TargetCost, CostBreakdown, Option<&str>)> = None;
        for target in model.targets() {
            if !report.supports_target(&target.target) {
                continue;
            }
            for device in environment.candidates(&target.target) {
                if !environment.telemetry.available(&target.target, device) {
                    continue;
                }
                let predicted = static_clock_prediction(report, target)?;
                let resolved = environment.telemetry.overlay(
                    &predicted,
                    device,
                    report.runtime_hints(),
                );
                let cost = cost.evaluate(&resolved, workload)?;
                let replace = best.as_ref().is_none_or(
                    |(current, current_cost, current_device)| {
                        cost.total_ns < current_cost.total_ns
                            || (cost.total_ns == current_cost.total_ns
                                && (target.target.preference(), &target.target)
                                    < (
                                        current.target.preference(),
                                        &current.target,
                                    ))
                            || (cost.total_ns == current_cost.total_ns
                                && target.target == current.target
                                && device < *current_device)
                    },
                );
                if replace {
                    best = Some((target, cost, device));
                }
            }
        }
        let (target, cost, device) =
            best.ok_or(Error::new(ErrorKind::TargetIneligible))?;
        Ok(Placement {
            used_wasm_fallback: target.target == Target::Wasm,
            target: target.target.clone(),
            cost,
            device: device.map(alloc::string::String::from),
        })
    }
}

fn static_clock_prediction(
    report: &CapabilityReport,
    target: &TargetCost,
) -> Result<TargetCost> {
    let mut predicted = target.clone();
    if !matches!(target.target, Target::Verilog(_)) {
        return Ok(predicted);
    }
    let Some(proof) = report.static_clock_proof() else {
        return Ok(predicted);
    };
    let Some(nanoseconds) = proof.schedule().nanoseconds_ceil() else {
        return Err(Error::new(ErrorKind::ArithmeticOverflow));
    };
    if nanoseconds > u128::from(u64::MAX) {
        return Err(Error::new(ErrorKind::ArithmeticOverflow));
    }
    predicted.execute.ns_per_query = nanoseconds as u64;
    Ok(predicted)
}

fn ceil_div(numerator: u128, denominator: u128) -> Result<u128> {
    if denominator == 0 {
        return Err(Error::new(ErrorKind::ArithmeticOverflow));
    }
    let quotient = numerator / denominator;
    let remainder = numerator % denominator;
    quotient
        .checked_add(u128::from(remainder != 0))
        .ok_or(Error::new(ErrorKind::ArithmeticOverflow))
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec};

    use super::{
        BuiltinCost, CostModel, ExecutionCost, PaperCrossover, PaperDecision,
        PaperIndis2026, PlacementPlanner, SteadyState, TargetCost,
        TransferCost, Workload,
    };
    use crate::{
        capability::{AnalysisHints, CapabilityReport, FunctionAnalyzer},
        emit::verilog::FpgaBoard,
        environment::{
            DeviceClass, DeviceInventory, DeviceResource, MetricKind,
            MetricOrigin, PlacementEnvironment, TelemetrySample,
            TelemetrySnapshot,
        },
        graph::{BasicBlock, Function, Signature, Terminator},
        target::Target,
    };

    fn empty_report() -> CapabilityReport {
        let mut function = Function::new("empty", Signature::default());
        function
            .blocks
            .push(BasicBlock::new(vec![], Terminator::Return(vec![])));
        FunctionAnalyzer
            .analyze(&function, AnalysisHints::default())
            .unwrap()
    }

    fn runtime_report(key: u64) -> CapabilityReport {
        let mut function = Function::new("runtime", Signature::default());
        function.runtime_hints.push(key);
        function
            .blocks
            .push(BasicBlock::new(vec![], Terminator::Return(vec![])));
        FunctionAnalyzer
            .analyze(&function, AnalysisHints::default())
            .unwrap()
    }

    fn static_clock_report(target: &str) -> CapabilityReport {
        let board = FpgaBoard::from_target(target).unwrap();
        let mut function = Function::new("static_clock", Signature::default());
        function
            .blocks
            .push(BasicBlock::new(vec![], Terminator::Return(vec![])));
        FunctionAnalyzer
            .analyze(
                &function,
                AnalysisHints {
                    machine_clock: Some(board.clock),
                },
            )
            .unwrap()
    }

    fn fpga_environment(target: &str) -> PlacementEnvironment {
        let mut environment = PlacementEnvironment::local();
        environment.devices.insert(DeviceResource::new(
            "fpga0",
            DeviceClass::Fpga,
            vec![Target::Verilog(String::from(target))],
        ));
        environment
    }

    fn target_cost(target: Target, ns_per_query: u64) -> TargetCost {
        TargetCost {
            target,
            transfer: TransferCost::LOCAL,
            execute: ExecutionCost {
                setup_ns: 0,
                ns_per_query,
            },
        }
    }

    #[test]
    fn reproduces_paper_crossover_without_rounding() {
        let model = PaperCrossover {
            sync_setup_ns: 81_570,
            sync_latency_ns: 6_148,
            offload_elapsed_ns: 18_935,
        };
        let threshold = model.threshold().unwrap();
        assert_eq!(threshold.numerator(), 81_570);
        assert_eq!(threshold.denominator(), 12_787);
        assert_eq!(model.compare(6), PaperDecision::Offload);
        assert_eq!(model.compare(7), PaperDecision::Synchronous);
    }

    #[test]
    fn selects_eligible_minimum() {
        let report = empty_report();
        let mut costs = CostModel::new(target_cost(Target::Wasm, 20)).unwrap();
        costs.insert(target_cost(Target::Ebpf, 5));
        let plan = PlacementPlanner
            .plan(&report, &costs, Workload::queries(8))
            .unwrap();
        assert_eq!(plan.target, Target::Ebpf);
        assert_eq!(plan.cost.total_ns, 40);
    }

    #[test]
    fn selects_and_replaces_cost_equations() {
        assert_eq!(BuiltinCost::default().name(), PaperIndis2026::NAME);
        assert_eq!(
            BuiltinCost::from_name(PaperIndis2026::NAME),
            Some(BuiltinCost::PaperIndis2026)
        );
        assert_eq!(
            BuiltinCost::from_name(SteadyState::NAME),
            Some(BuiltinCost::SteadyState)
        );
        assert_eq!(BuiltinCost::from_name("unknown"), None);

        let report = empty_report();
        let mut costs = CostModel::new(target_cost(Target::Wasm, 20)).unwrap();
        let mut ebpf = target_cost(Target::Ebpf, 5);
        ebpf.execute.setup_ns = 100;
        costs.insert(ebpf);
        let workload = Workload::queries(1);

        let default = PlacementPlanner.plan(&report, &costs, workload).unwrap();
        let warmed = PlacementPlanner
            .plan_with_cost(&report, &costs, workload, &SteadyState)
            .unwrap();
        assert_eq!(default.target, Target::Wasm);
        assert_eq!(warmed.target, Target::Ebpf);
    }

    #[test]
    fn refines_placement_with_verified_exact_clock_timing() {
        let target = "xilinx-alveo-u250-250mhz";
        let report = static_clock_report(target);
        let mut costs = CostModel::new(target_cost(Target::Wasm, 8)).unwrap();
        costs.insert(target_cost(Target::Verilog(String::from(target)), 50));

        let plan = PlacementPlanner
            .plan_with_environment(
                &report,
                &costs,
                Workload::queries(1),
                &fpga_environment(target),
            )
            .unwrap();

        assert_eq!(plan.target, Target::Verilog(String::from(target)));
        assert_eq!(plan.cost.execute_ns, 4);
    }

    #[test]
    fn telemetry_overrides_verified_static_clock_prediction() {
        let target = "xilinx-alveo-u250-250mhz";
        let verilog = Target::Verilog(String::from(target));
        let report = static_clock_report(target);
        let mut costs = CostModel::new(target_cost(Target::Wasm, 8)).unwrap();
        costs.insert(target_cost(verilog.clone(), 50));
        let mut environment = fpga_environment(target);
        environment.telemetry.push(TelemetrySample {
            sequence: 1,
            origin: MetricOrigin::External,
            kind: MetricKind::ExecutionNsPerQuery,
            target: verilog,
            device: None,
            value: 20,
        });

        let plan = PlacementPlanner
            .plan_with_environment(
                &report,
                &costs,
                Workload::queries(1),
                &environment,
            )
            .unwrap();

        assert_eq!(plan.target, Target::Wasm);
        assert_eq!(plan.cost.execute_ns, 8);
    }

    #[test]
    fn selects_the_lowest_cost_dra_device() {
        let report = empty_report();
        let mut costs = CostModel::new(target_cost(Target::Wasm, 100)).unwrap();
        costs.insert(target_cost(Target::Cuda, 50));
        costs.insert(target_cost(Target::Cxl, 40));
        assert!(report.supports_target(&Target::Cxl));

        let mut devices = DeviceInventory::default();
        for id in ["gpu0", "gpu1"] {
            devices.insert(DeviceResource::new(
                id,
                DeviceClass::Gpu,
                vec![Target::Cuda],
            ));
        }
        devices.insert(DeviceResource::new(
            "cxl0",
            DeviceClass::Cxl,
            vec![Target::Cxl],
        ));
        let mut telemetry = TelemetrySnapshot::default();
        for (device, value) in [("gpu0", 30), ("gpu1", 5)] {
            telemetry.push(TelemetrySample {
                sequence: 1,
                origin: MetricOrigin::External,
                kind: MetricKind::ExecutionNsPerQuery,
                target: Target::Cuda,
                device: Some(String::from(device)),
                value,
            });
        }
        let environment = PlacementEnvironment {
            devices,
            telemetry,
            host_available: true,
        };
        let plan = PlacementPlanner
            .plan_with_environment(
                &report,
                &costs,
                Workload::queries(1),
                &environment,
            )
            .unwrap();
        assert_eq!(plan.target, Target::Cuda);
        assert_eq!(plan.device.as_deref(), Some("gpu1"));
        assert_eq!(plan.cost.total_ns, 5);
    }

    #[test]
    fn runtime_hint_overlays_execution_cost_for_matching_device() {
        let report = runtime_report(7);
        let mut costs = CostModel::new(target_cost(Target::Wasm, 20)).unwrap();
        costs.insert(target_cost(Target::Cuda, 50));
        let mut devices = DeviceInventory::default();
        for id in ["gpu0", "gpu1"] {
            devices.insert(DeviceResource::new(
                id,
                DeviceClass::Gpu,
                vec![Target::Cuda],
            ));
        }
        let mut telemetry = TelemetrySnapshot::default();
        for (sequence, key, device, value) in [
            (1, 7, "gpu0", 8),
            (2, 7, "gpu0", 4),
            (3, 8, "gpu0", 1),
            (4, 7, "gpu1", 6),
        ] {
            telemetry.push(TelemetrySample {
                sequence,
                origin: MetricOrigin::Runtime,
                kind: MetricKind::RuntimeHint(key),
                target: Target::Cuda,
                device: Some(String::from(device)),
                value,
            });
        }
        let plan = PlacementPlanner
            .plan_with_environment(
                &report,
                &costs,
                Workload::queries(3),
                &PlacementEnvironment {
                    devices,
                    telemetry,
                    host_available: true,
                },
            )
            .unwrap();
        assert_eq!(plan.target, Target::Cuda);
        assert_eq!(plan.device.as_deref(), Some("gpu0"));
        assert_eq!(plan.cost.execute_ns, 12);
    }
}
