use alloc::{format, string::String, vec::Vec};
use core::fmt::Write;

use polyasm::Module;
use polyasm_compiler::BuiltinCost;
use polyasm_runtime::{
    AutoPlacement, LoopbackHost, PolyasmWork, PolyasmWorkModule,
    PortableHostAdapter, WorkDemand,
};
use wasm_direct_core::{
    dylib::{abi::GuestPoll, handle::GuestWorkHandle},
    edma::result::Return,
};

use crate::{
    args::PlacementSources,
    error::{Error, Result},
    placement_text, runner,
};

/// The versioned authority published for every `--work-budget` bound.
const BUDGET_EQUATION: &str = "polytime-work-service-budget";
const BUDGET_VERSION: u32 = 1;

type WorkProvider = PortableHostAdapter<LoopbackHost>;

/// Plans every selected work in one artifact under the CLI environment.
///
/// Answers `None` when the artifact publishes no work-lifecycle table, so the
/// caller keeps the module-entry path.
pub fn plan(
    bytes: &[u8],
    cost: BuiltinCost,
    placement: &AutoPlacement,
    sources: &PlacementSources,
) -> Result<Option<String>> {
    let Some(module) = bind(bytes, placement)? else {
        return Ok(None);
    };
    reject_replaced_equation(cost)?;
    let domain = polyasm::decode(bytes)?;
    let bounds = demand(sources)?;
    let mut output = String::new();
    environment_records(&mut output, placement, module.ids().len())?;
    for id in selection(&module, sources)? {
        let work = instantiate(&module, id, placement, bounds)?;
        placement_records(&mut output, &domain, id, &work)?;
    }
    Ok(Some(output))
}

/// Runs exactly one selected work in an artifact under the CLI environment.
///
/// Answers `None` when the artifact publishes no work-lifecycle table.
pub fn run(
    bytes: &[u8],
    args: &[String],
    cost: BuiltinCost,
    placement: &AutoPlacement,
    sources: &PlacementSources,
    show_placement: bool,
) -> Result<Option<String>> {
    let Some(module) = bind(bytes, placement)? else {
        return Ok(None);
    };
    reject_replaced_equation(cost)?;
    if !args.is_empty() {
        return Err(Error::message(
            "a work takes no command-line argument: the format publishes no work parameter ABI",
        ));
    }
    if placement.workload().queries != 1 {
        return Err(Error::message(
            "one work run completes one query: --queries must be 1",
        ));
    }
    let selected = selection(&module, sources)?;
    let [id] = selected.as_slice() else {
        return Err(Error::message(
            "run executes one work: name its identity with --work <id>",
        ));
    };
    let domain = polyasm::decode(bytes)?;
    let mut work = instantiate(&module, *id, placement, demand(sources)?)?;
    let mut output = String::new();
    if show_placement {
        environment_records(&mut output, placement, module.ids().len())?;
        placement_records(&mut output, &domain, *id, &work)?;
    }
    complete(&mut work)?;
    if show_placement {
        placement_text::executed_records(
            &mut output,
            work.backend_executions(),
        )?;
        placement_text::routed_records(
            &mut output,
            &domain,
            work.region_executions(),
        )?;
    }
    let epipe = runner::execution_text(work.host_mut().host().output(), &[])?;
    output.push_str(&epipe);
    Ok(Some(output))
}

/// Binds the CLI host and the CLI environment to one work-lifecycle artifact.
///
/// The environment carries the host identity and the Prometheus activation and
/// region samples. Without it no region of this work acquires a
/// `RegionTelemetryIdentity`, so every region keeps the reference-only
/// internal-Wasm candidate instead of reaching a generation-2 lane.
fn bind(
    bytes: &[u8],
    placement: &AutoPlacement,
) -> Result<Option<PolyasmWorkModule<WorkProvider>>> {
    let Ok(module) = PolyasmWorkModule::decode(bytes) else {
        return Ok(None);
    };
    let module = module.with_host(PortableHostAdapter::new(runner::host()?))?;
    Ok(Some(module.with_placement_environment(
        placement.environment().clone(),
    )))
}

fn complete(work: &mut PolyasmWork<WorkProvider>) -> Result<()> {
    work.layout().validate_typed::<(), Return<()>>().map_err(
        |_| {
            Error::message(
                "polytime runs a `() -> ()` work: the format publishes no work parameter ABI",
            )
        },
    )?;
    let mut state = work.start();
    while state == GuestPoll::Pending {
        state = work.poll();
    }
    if state != GuestPoll::Ready {
        return Err(Error::message("work future trapped before completion"));
    }
    let returned = work.ret().cast::<Return<()>>();
    // SAFETY: `validate_typed` proved this slot is exactly one `Return<()>`
    // inside the validated state allocation, and `Ready` proved the guest
    // wrote it. It is read before `Dealloc` invalidates the state.
    unsafe { (*returned).take() }?;
    work.complete_execution()?;
    Ok(())
}

fn demand(sources: &PlacementSources) -> Result<WorkDemand> {
    let budget = sources.work_budget.ok_or_else(|| {
        Error::message(
            "a work is planned only under an enforced --work-budget <polls>:<allocs>:<deallocs>",
        )
    })?;
    Ok(WorkDemand::service_budget(
        BUDGET_EQUATION,
        BUDGET_VERSION,
        budget.polls,
        budget.heap_allocs,
        budget.heap_deallocs,
    ))
}

fn environment_records(
    output: &mut String,
    placement: &AutoPlacement,
    works: usize,
) -> Result<()> {
    let environment = placement.environment();
    let failed = |_| Error::message("work report allocation failed");
    writeln!(output, "works: {works}").map_err(failed)?;
    writeln!(output, "queries: {}", placement.workload().queries)
        .map_err(failed)?;
    writeln!(
        output,
        "input-bytes-per-query: {}",
        placement.workload().input_bytes_per_query,
    )
    .map_err(failed)?;
    writeln!(
        output,
        "output-bytes-per-query: {}",
        placement.workload().output_bytes_per_query,
    )
    .map_err(failed)?;
    writeln!(
        output,
        "host-identity: {}",
        placement_text::host_identity(environment.host_identity),
    )
    .map_err(failed)?;
    writeln!(
        output,
        "telemetry-samples: {}",
        environment.telemetry.samples().len()
            + environment.telemetry.activation_samples().len()
            + environment.telemetry.region_samples().len(),
    )
    .map_err(failed)?;
    writeln!(
        output,
        "dra-resources: {}",
        environment.devices.resources().len(),
    )
    .map_err(failed)
}

fn instantiate(
    module: &PolyasmWorkModule<WorkProvider>,
    id: u32,
    placement: &AutoPlacement,
    demand: WorkDemand,
) -> Result<PolyasmWork<WorkProvider>> {
    Ok(module
        .get(id)?
        .instantiate_with_workload_and_demand(placement.workload(), demand)?)
}

fn placement_records(
    output: &mut String,
    domain: &Module,
    id: u32,
    work: &PolyasmWork<WorkProvider>,
) -> Result<()> {
    writeln!(output, "work: id={id} hybrid={}", work.is_hybrid())
        .map_err(|_| Error::message("work report allocation failed"))?;
    let evidence = work.placement_evidence().ok_or_else(|| {
        Error::message("work retained no graph-unit placement evidence")
    })?;
    placement_text::placement_record(output, evidence)?;
    if let Some(paper) = evidence.paper {
        placement_text::paper_record(output, "paper-cost", &paper)?;
    }
    placement_text::candidate_records(
        output,
        work.candidate_availability(),
        work.region_preparations(),
    )?;
    placement_text::prepared_records(output, domain, work.region_preparations())
}

fn reject_replaced_equation(cost: BuiltinCost) -> Result<()> {
    if cost == BuiltinCost::default() {
        return Ok(());
    }
    Err(Error::message(format!(
        "a work lifecycle solves with {}: --cost {} cannot replace it",
        BuiltinCost::default().name(),
        cost.name(),
    )))
}

fn selection(
    module: &PolyasmWorkModule<WorkProvider>,
    sources: &PlacementSources,
) -> Result<Vec<u32>> {
    let published = module.ids().collect::<Vec<_>>();
    let Some(selected) = sources.work else {
        if published.is_empty() {
            return Err(Error::message("artifact publishes no work identity"));
        }
        return Ok(published);
    };
    if !published.contains(&selected) {
        return Err(Error::message(format!(
            "artifact publishes no work identity {selected}"
        )));
    }
    Ok(alloc::vec![selected])
}

#[cfg(test)]
mod tests {
    use polyasm_compiler::Workload;

    use super::*;
    use crate::args::WorkBudget;

    #[test]
    fn a_module_without_a_work_table_keeps_the_module_path() {
        let placement = AutoPlacement::local(Workload::queries(1)).unwrap();
        let module = polyasm::encode(&crate::example::hello()).unwrap();
        assert!(
            plan(
                &module,
                BuiltinCost::default(),
                &placement,
                &PlacementSources::default(),
            )
            .unwrap()
            .is_none()
        );
        assert!(
            run(
                &module,
                &[],
                BuiltinCost::default(),
                &placement,
                &PlacementSources::default(),
                false,
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn an_unbounded_or_re_costed_work_is_refused() {
        let mut sources = PlacementSources::default();
        assert!(demand(&sources).is_err());
        sources.work_budget = Some(WorkBudget {
            heap_allocs: 4,
            heap_deallocs: 4,
            polls: 8,
        });
        assert!(demand(&sources).is_ok());
        assert!(reject_replaced_equation(BuiltinCost::default()).is_ok());
        assert!(reject_replaced_equation(BuiltinCost::SteadyState).is_err());
    }
}
