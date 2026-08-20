use alloc::vec::Vec;

use crate::{
    capability::{AnalysisHints, CapabilityReport, FunctionAnalyzer},
    cost::{Cost, CostModel, PaperIndis2026, PlacementPlanner, Workload},
    environment::PlacementEnvironment,
    error::{Error, ErrorKind, Result},
    feedback::ModuleDigest,
    graph::{BlockId, Function},
};

use super::{
    closing::close_region,
    demand::conservative_visits,
    liveness::{Liveness, registers},
    model::{GraphPlan, Region},
};

/// Partitions a CFG into closed block subgraphs and places each independently.
#[derive(Copy, Clone, Debug, Default)]
pub struct GraphPartitioner;

impl GraphPartitioner {
    /// Produces a deterministic per-block offload and Wasm-fallback plan.
    pub fn plan(
        &self,
        function: &Function,
        hints: AnalysisHints,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
    ) -> Result<GraphPlan> {
        self.plan_with_context_and_cost(
            function,
            hints,
            model,
            workload,
            workload,
            environment,
            None,
            None,
            &PaperIndis2026,
        )
    }

    /// Produces a plan for a concrete fixed guest-memory size.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_with_memory(
        &self,
        function: &Function,
        hints: AnalysisHints,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
        memory_pages: u32,
    ) -> Result<GraphPlan> {
        self.plan_with_context_and_cost(
            function,
            hints,
            model,
            workload,
            workload,
            environment,
            Some(memory_pages),
            None,
            &PaperIndis2026,
        )
    }

    /// Produces a graph plan using a caller-selected cost equation.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_with_cost<C>(
        &self,
        function: &Function,
        hints: AnalysisHints,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
        cost: &C,
    ) -> Result<GraphPlan>
    where
        C: Cost + ?Sized,
    {
        self.plan_with_context_and_cost(
            function,
            hints,
            model,
            workload,
            workload,
            environment,
            None,
            None,
            cost,
        )
    }

    /// Produces a memory-aware plan using a caller-selected cost equation.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_with_memory_and_cost<C>(
        &self,
        function: &Function,
        hints: AnalysisHints,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
        memory_pages: u32,
        cost: &C,
    ) -> Result<GraphPlan>
    where
        C: Cost + ?Sized,
    {
        self.plan_with_context_and_cost(
            function,
            hints,
            model,
            workload,
            workload,
            environment,
            Some(memory_pages),
            None,
            cost,
        )
    }

    /// Evaluates candidates for the complete workload while deriving CFG
    /// visits from a separate per-invocation demand workload.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn plan_with_memory_and_cost_for_demand<C>(
        &self,
        function: &Function,
        hints: AnalysisHints,
        model: &CostModel,
        workload: Workload,
        demand_workload: Workload,
        environment: &PlacementEnvironment,
        memory_pages: u32,
        artifact: Option<ModuleDigest>,
        function_index: u32,
        cost: &C,
    ) -> Result<GraphPlan>
    where
        C: Cost + ?Sized,
    {
        if workload.input_bytes_per_query
            != demand_workload.input_bytes_per_query
            || workload.output_bytes_per_query
                != demand_workload.output_bytes_per_query
        {
            return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
        }
        self.plan_with_context_and_cost(
            function,
            hints,
            model,
            workload,
            demand_workload,
            environment,
            Some(memory_pages),
            artifact.map(|artifact| (artifact, function_index)),
            cost,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn plan_with_context_and_cost<C>(
        &self,
        function: &Function,
        hints: AnalysisHints,
        model: &CostModel,
        workload: Workload,
        demand_workload: Workload,
        environment: &PlacementEnvironment,
        memory_pages: Option<u32>,
        telemetry_identity: Option<(ModuleDigest, u32)>,
        cost: &C,
    ) -> Result<GraphPlan>
    where
        C: Cost + ?Sized,
    {
        let whole = analyze(function, hints, memory_pages)?;
        let live = Liveness::analyze(function, &whole)?;
        let visits = conservative_visits(function, &whole, demand_workload)?;
        let mut regions = Vec::new();
        for (block, source) in function.blocks.iter().enumerate() {
            let block = block as BlockId;
            if !whole.cfg().is_reachable(block) {
                continue;
            }
            let inputs = live.inputs(block);
            let outputs = live.outputs(block);
            let kernel = close_region(function, block, inputs, &outputs)?;
            let report = analyze(&kernel, hints, memory_pages)?;
            let (placement, candidates) = if let Some((artifact, function)) =
                telemetry_identity
            {
                PlacementPlanner.plan_region_candidates_for_reselection(
                    &report,
                    model,
                    workload,
                    environment,
                    cost,
                    artifact,
                    function,
                    block,
                )?
            } else {
                PlacementPlanner.plan_with_candidates_and_environment_and_cost(
                    &report,
                    model,
                    workload,
                    environment,
                    cost,
                )?
            };
            regions.push(Region {
                block,
                candidates,
                inputs: registers(inputs),
                outputs: registers(outputs),
                function: kernel,
                report,
                placement,
                terminator: source.terminator.clone(),
                visits: visits[block as usize],
            });
        }
        Ok(GraphPlan {
            entry: function.entry,
            regions,
        })
    }
}

fn analyze(
    function: &Function,
    hints: AnalysisHints,
    memory_pages: Option<u32>,
) -> Result<CapabilityReport> {
    match memory_pages {
        Some(memory_pages) => {
            FunctionAnalyzer.analyze_with_memory(function, hints, memory_pages)
        }
        None => FunctionAnalyzer.analyze(function, hints),
    }
}
