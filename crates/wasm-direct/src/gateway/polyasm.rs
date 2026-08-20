use core::sync::atomic::{AtomicBool, Ordering};
use std::{cell::RefCell, fs, rc::Rc, sync::Arc};

use clap::Parser;
use polyasm_host::{BudgetedCorePortableHost, LinkedWorkCoreAbi, map_result};
use polyasm_runtime::{
    Limits, PolyasmWork, PolyasmWorkModule, PolyasmWorkTemplate,
    UnsupportedPortableHost, WorkDemand, WorkExecutionSummary, Workload,
    polyasm::polyasm_format::work, polyasm_compiler::ExecutionLane,
};
use wasm_direct_core::{
    dylib::handle::{GuestWorkHandleExt, TypedGuestWork},
    error::bail,
    path::PathBuf,
    result::Result,
};
use wasm_direct_http::{
    HttpHandle, HttpRoutePatternOwned, HttpServerPool, LazyHttpHandle,
};

use super::{HttpRouter, NAME, NAMESPACE};

type Arch = u32;

/// The numeric host provider bound to one fixed-memory guest work.
type WorkHost = BudgetedCorePortableHost<LinkedWorkCoreAbi>;

/// The versioned authority for the operator's fixed per-request budget.
const BUDGET_EQUATION: &str = "wasm-direct-gateway-work-service-budget";
const BUDGET_VERSION: u32 = 1;

/// The registered workload identity of the served guest service graph.
const WORKLOAD: &str = "s3";

/// The execution-authoritative numeric identity of the served guest work.
///
/// The canonical symbol is resolved here, at compile time; the loader itself
/// dispatches this number and never resolves a namespace or a name.
const WORK: u32 = work::compiler_id(NAMESPACE, NAME);

/// A global PolyASM work engine builder.
///
/// Every boundary is a required operator limit, not an inferred measurement:
/// a service that cannot name its envelope cannot be admitted.
#[derive(Debug, Parser)]
#[group(skip)]
pub(super) struct EngineBuilder {
    /// Maximum guest heap allocations for one request.
    #[arg(
        long = "polyasm-max-heap-alloc-calls-per-request",
        env = "POLYASM_MAX_HEAP_ALLOC_CALLS_PER_REQUEST",
        value_name = "COUNT"
    )]
    max_heap_alloc_calls: u64,

    /// Maximum guest heap deallocations for one request.
    #[arg(
        long = "polyasm-max-heap-dealloc-calls-per-request",
        env = "POLYASM_MAX_HEAP_DEALLOC_CALLS_PER_REQUEST",
        value_name = "COUNT"
    )]
    max_heap_dealloc_calls: u64,

    /// Maximum host input bytes for one request.
    #[arg(
        long = "polyasm-max-input-bytes-per-request",
        env = "POLYASM_MAX_INPUT_BYTES_PER_REQUEST",
        value_name = "BYTES"
    )]
    max_input_bytes: u64,

    /// Maximum host output bytes for one request.
    #[arg(
        long = "polyasm-max-output-bytes-per-request",
        env = "POLYASM_MAX_OUTPUT_BYTES_PER_REQUEST",
        value_name = "BYTES"
    )]
    max_output_bytes: u64,

    /// Maximum guest Poll calls for one request.
    #[arg(
        long = "polyasm-max-poll-calls-per-request",
        env = "POLYASM_MAX_POLL_CALLS_PER_REQUEST",
        value_name = "COUNT"
    )]
    max_poll_calls: u64,
}

impl EngineBuilder {
    /// Creates an [`Engine`].
    pub(super) fn build(self) -> Result<Engine> {
        let Self {
            max_heap_alloc_calls,
            max_heap_dealloc_calls,
            max_input_bytes,
            max_output_bytes,
            max_poll_calls,
        } = self;

        // validate
        if max_heap_alloc_calls == 0
            || max_heap_dealloc_calls == 0
            || max_input_bytes == 0
            || max_output_bytes == 0
            || max_poll_calls == 0
        {
            bail!(
                InvalidInput,
                "every PolyASM per-request service boundary must be nonzero"
            )
        }

        // complete
        Ok(Engine {
            demand: WorkDemand::service_budget(
                BUDGET_EQUATION,
                BUDGET_VERSION,
                max_poll_calls,
                max_heap_alloc_calls,
                max_heap_dealloc_calls,
            ),
            limits: Limits::default(),
            workload: Workload {
                queries: 1,
                input_bytes_per_query: max_input_bytes,
                output_bytes_per_query: max_output_bytes,
            },
        })
    }
}

/// A global PolyASM work engine.
#[derive(Copy, Clone, Debug)]
pub(super) struct Engine {
    demand: WorkDemand,
    limits: Limits,
    workload: Workload,
}

impl Engine {
    /// Creates a new [`WorkModule`] with given file.
    fn load(&self, filename: &PathBuf) -> Result<WorkModule> {
        let bytes = fs::read(filename.to_std())?;
        let module = map_result(PolyasmWorkModule::decode(&bytes))?
            .with_limits(self.limits);
        Ok(WorkModule {
            engine: *self,
            module,
        })
    }

    /// Loads one `.poly` guest work and registers its HTTP route.
    pub(super) async fn build_http_handle(
        &self,
        server: &HttpServerPool<HttpRouter>,
        filename: PathBuf,
    ) -> Result<()> {
        // load
        let module = self.load(&filename)?;

        // parse the manifest
        let route: HttpRoutePatternOwned =
            module.get(WORK)?.instantiate()?.manifest()?;

        // create a handler
        #[cfg(feature = "tracing")]
        let key = filename.to_string();
        let engine = *self;
        let report = Arc::new(Report {
            artifact: artifact(&filename),
            reported: AtomicBool::new(false),
        });
        let handler = move || {
            // cast
            let mut work: TypedGuestWork<(Arch,), (), _> =
                module.get(WORK).ok()?.instantiate().ok()?.typed().ok()?;

            // allocate
            let (virt, phy) =
                work.alloc_uninit::<LazyHttpHandle<Arch>>().ok()?;

            #[cfg(feature = "tracing")]
            ::tracing::debug!("Created a new handler instance: {key}");

            // one fixed memory serves every request of this instance
            let report = report.clone();
            let work = Rc::new(RefCell::new(work));

            // delegate
            Some(move |mut handle: HttpHandle| {
                // Clone
                unsafe { phy.as_mut_unchecked().clone_from(&mut handle) };

                let report = report.clone();
                let work = work.clone();
                async move {
                    // NOTE: One request future at a time borrows this work.
                    let mut work = work.borrow_mut();
                    begin(&mut work, engine.workload)?;
                    (*work)(virt).await?;
                    complete(&mut work, &report)
                }
            })
        };

        // register
        let key = filename.clone();
        if let Err(error) = server.register(key, route, handler).await {
            #[cfg(feature = "tracing")]
            ::tracing::error!("Failed to register an HTTP handler: {error}");
            let _ = error;
        }

        // complete
        #[cfg(feature = "tracing")]
        ::tracing::info!(
            "Loaded an HTTP handler: {}",
            filename.to_std().display()
        );
        Ok(())
    }
}

/// A decoded PolyASM work module shared by every gateway worker.
#[derive(Clone)]
struct WorkModule {
    engine: Engine,
    module: PolyasmWorkModule<UnsupportedPortableHost>,
}

impl WorkModule {
    /// Creates a new [`WorkTemplate`] with its own numeric host provider.
    fn get(&self, id: u32) -> Result<WorkTemplate> {
        // SAFETY: This provider is a factory for the fixed-memory work the
        // returned template instantiates. Every call and finalization it
        // performs belongs to that work, inside this active runtime.
        let abi = unsafe { LinkedWorkCoreAbi::new_for_work() };
        let host = BudgetedCorePortableHost::with_abi(
            abi,
            self.engine.workload.input_bytes_per_query,
            self.engine.workload.output_bytes_per_query,
        )?;
        let module = map_result(self.module.clone().with_host(host))?;
        Ok(WorkTemplate {
            engine: self.engine,
            template: map_result(module.get(id))?,
        })
    }
}

/// A reusable PolyASM guest-work template.
struct WorkTemplate {
    engine: Engine,
    template: PolyasmWorkTemplate<WorkHost>,
}

impl WorkTemplate {
    /// Creates one work over a newly allocated, permanently fixed memory.
    fn instantiate(&self) -> Result<PolyasmWork<WorkHost>> {
        map_result(self.template.instantiate_with_workload_and_demand(
            self.engine.workload,
            self.engine.demand,
        ))
    }
}

/// One artifact's first-success publication state, shared by every worker.
#[derive(Debug)]
struct Report {
    artifact: String,
    reported: AtomicBool,
}

/// Returns the artifact identity published by execution evidence.
fn artifact(filename: &PathBuf) -> String {
    let path: &str = filename;
    filename.file_name().unwrap_or(path).into()
}

/// Opens one request envelope over a work reused by the previous request.
fn begin(work: &mut PolyasmWork<WorkHost>, workload: Workload) -> Result<()> {
    work.host_mut().try_reset_request(
        workload.input_bytes_per_query,
        workload.output_bytes_per_query,
    )
}

/// Finalizes one completed request and publishes its selected-plan evidence.
fn complete(work: &mut PolyasmWork<WorkHost>, report: &Report) -> Result<()> {
    match verify(work) {
        Ok((summary, retained)) => {
            // Only the first success of each artifact is published, so a
            // measured campaign never pays for repeated logging.
            if !report.reported.swap(true, Ordering::Relaxed) {
                publish(&report.artifact, summary, retained)
            }
            Ok(())
        }
        Err(error) => {
            eprintln!(
                "POLYASM_WORK_EXECUTION_ERROR workload={WORKLOAD} \
                 artifact={} work_id={WORK}",
                report.artifact,
            );
            Err(error)
        }
    }
}

/// Verifies one finalized request against its own committed optimal plan.
fn verify(
    work: &mut PolyasmWork<WorkHost>,
) -> Result<(WorkExecutionSummary, [usize; 4])> {
    // finalize the real Dealloc before any evidence is read
    map_result(work.complete_execution())?;
    let summary = map_result(work.verify_execution_integrity())?;

    // the join is meaningless unless the committed plan is a proved optimum
    let evidence = work.execution_evidence();
    if !work
        .placement_evidence()
        .is_some_and(|placement| placement.optimal)
    {
        bail!(InvalidData, "PolyASM request ran on a non-optimal plan")
    }

    // count the candidates the selected plan actually retained
    let mut retained = [0_usize; 4];
    for invocation in evidence.invocations() {
        for candidate in invocation.candidate_availability() {
            let lane = match candidate.activation.lane {
                ExecutionLane::EbpfKernel => 0,
                ExecutionLane::EbpfUser => 1,
                ExecutionLane::VerilogEmulator => 2,
                ExecutionLane::Wasm => 3,
                ExecutionLane::VerilogDevice | ExecutionLane::OtherDevice => {
                    continue;
                }
            };
            retained[lane] += 1;
        }
    }
    if retained.contains(&0) {
        bail!(
            InvalidData,
            "PolyASM selected plan lacks complete four-lane candidate coverage"
        )
    }
    Ok((summary, retained))
}

/// Writes one artifact's verified selected-plan record.
fn publish(
    artifact: &str,
    summary: WorkExecutionSummary,
    retained: [usize; 4],
) {
    eprintln!(
        "POLYASM_WORK_EXECUTION workload={WORKLOAD} artifact={artifact} \
         work_id={WORK} schema=selected-plan-v1 integrity=verified \
         plan_optimal=true selected_ebpf_kernel_completed={} \
         selected_ebpf_user_completed={} \
         selected_verilog_emulator_completed={} selected_wasm_completed={} \
         candidate_ebpf_kernel_retained={} candidate_ebpf_user_retained={} \
         candidate_verilog_emulator_retained={} candidate_wasm_retained={}",
        summary.ebpf_kernel,
        summary.ebpf_user,
        summary.verilog,
        summary.wasm,
        retained[0],
        retained[1],
        retained[2],
        retained[3],
    )
}
