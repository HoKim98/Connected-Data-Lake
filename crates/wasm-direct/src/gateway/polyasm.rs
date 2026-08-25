use core::num::{NonZeroU32, NonZeroU64};
use std::{
    cell::RefCell,
    fs,
    future::poll_fn,
    mem,
    rc::Rc,
    sync::{Arc, Mutex},
    task::{Poll, Waker},
};

use clap::Parser;
use polyasm_host::{BudgetedCorePortableHost, LinkedWorkCoreAbi, map_result};
use polyasm_runtime::{
    Limits, PolyasmWork, PolyasmWorkModule, PolyasmWorkTemplate,
    UnsupportedPortableHost, WorkDemand, Workload,
    local_host_bound_environment, polyasm::polyasm_format::work,
    polyasm_compiler::environment::PlacementEnvironment,
    publish_lane_measurements,
};
use wasm_direct_core::{
    dylib::handle::{GuestWorkHandleExt, TypedGuestWork},
    error::{Error, bail},
    path::PathBuf,
    result::Result,
};
use wasm_direct_http::{
    HttpHandle, HttpRoutePatternOwned, HttpServerPool, LazyHttpHandle,
};

use crate::gateway::{HttpRouter, NAME, NAMESPACE};

type Arch = u32;

/// The numeric host provider bound to one fixed-memory guest work.
type WorkHost = BudgetedCorePortableHost<LinkedWorkCoreAbi>;

fn monotonic_ns() -> ::polyasm_runtime::Result<u64> {
    ::polyasm_runtime::linux::monotonic_ns().map_err(|_| {
        ::polyasm_runtime::Error::new(
            ::polyasm_runtime::ErrorKind::MemoryUnavailable,
            u32::MAX,
            u32::MAX,
        )
    })
}

/// The versioned authority for the operator's fixed per-request budget.
const BUDGET_EQUATION: &str = "wasm-direct-gateway-work-service-budget";
const BUDGET_VERSION: u32 = 1;

/// The execution-authoritative numeric identity of the served guest work.
///
/// The canonical symbol is resolved here, at compile time; the loader itself
/// dispatches this number and never resolves a namespace or a name.
pub(crate) const WORK: u32 = work::compiler_id(NAMESPACE, NAME);

/// A global PolyASM work engine builder.
///
/// Every boundary is a required operator limit, not an inferred measurement:
/// a service that cannot name its envelope cannot be admitted.
#[derive(Debug, Parser)]
#[group(skip)]
pub(crate) struct EngineBuilder {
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

    /// Maximum guest instructions for one guest invocation.
    #[arg(
        long = "polyasm-max-instructions-per-invocation",
        env = "POLYASM_MAX_INSTRUCTIONS_PER_INVOCATION",
        value_name = "COUNT"
    )]
    max_instructions_per_invocation: NonZeroU64,

    /// Maximum nested guest call depth for one guest invocation.
    ///
    /// The served guests are built on the dev profile, where nothing is
    /// inlined and one `core::fmt` call nests far deeper than the leaf guest
    /// [`Limits::default`] sizes, so this boundary is declared rather than
    /// inherited.
    #[arg(
        long = "polyasm-max-call-depth-per-invocation",
        env = "POLYASM_MAX_CALL_DEPTH_PER_INVOCATION",
        value_name = "DEPTH"
    )]
    max_call_depth_per_invocation: NonZeroU32,
}

impl EngineBuilder {
    /// Creates an [`Engine`].
    pub(crate) fn build(self) -> Result<Engine> {
        let Self {
            max_call_depth_per_invocation,
            max_heap_alloc_calls,
            max_heap_dealloc_calls,
            max_input_bytes,
            max_instructions_per_invocation,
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
            limits: Limits {
                call_depth: max_call_depth_per_invocation.get(),
                fuel: max_instructions_per_invocation.get(),
            },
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
pub(crate) struct Engine {
    demand: WorkDemand,
    limits: Limits,
    workload: Workload,
}

impl Engine {
    /// The workload this engine bounds every instantiated work by.
    pub(crate) const fn workload(&self) -> Workload {
        self.workload
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum RoutePhase {
    Unmeasured,
    Measuring,
    Ready,
    Failed,
}

struct RoutePlacement {
    environment: PlacementEnvironment,
    phase: RoutePhase,
    waiters: Vec<Waker>,
}

impl RoutePlacement {
    fn new(environment: PlacementEnvironment) -> Self {
        Self {
            environment,
            phase: RoutePhase::Unmeasured,
            waiters: Vec::new(),
        }
    }
}

enum RouteExecution {
    Measure {
        environment: PlacementEnvironment,
        lease: MeasurementLease,
    },
    Optimal(PlacementEnvironment),
}

struct MeasurementLease {
    committed: bool,
    route: Arc<Mutex<RoutePlacement>>,
}

impl MeasurementLease {
    fn commit(mut self, environment: PlacementEnvironment) -> Result<()> {
        let waiters = {
            let mut route = self.route.lock().map_err(|_| {
                Error::InvalidData(format_args!(
                    "poisoned PolyASM route-placement state"
                ))
            })?;
            if route.phase != RoutePhase::Measuring {
                bail!(InvalidData, "PolyASM route measurement lost ownership")
            }
            route.environment = environment;
            route.phase = RoutePhase::Ready;
            mem::take(&mut route.waiters)
        };
        self.committed = true;
        for waiter in waiters {
            waiter.wake();
        }
        Ok(())
    }
}

impl Drop for MeasurementLease {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let waiters = self.route.lock().ok().and_then(|mut route| {
            if route.phase != RoutePhase::Measuring {
                return None;
            }
            route.phase = RoutePhase::Failed;
            Some(mem::take(&mut route.waiters))
        });
        if let Some(waiters) = waiters {
            for waiter in waiters {
                waiter.wake();
            }
        }
    }
}

async fn placement_for_request(
    route: Arc<Mutex<RoutePlacement>>,
) -> Result<RouteExecution> {
    poll_fn(move |context| {
        let mut state = match route.lock() {
            Ok(state) => state,
            Err(_) => {
                return Poll::Ready(Err(Error::InvalidData(format_args!(
                    "poisoned PolyASM route-placement state"
                ))));
            }
        };
        match state.phase {
            RoutePhase::Unmeasured => {
                let environment = state.environment.clone();
                state.phase = RoutePhase::Measuring;
                Poll::Ready(Ok(RouteExecution::Measure {
                    environment,
                    lease: MeasurementLease {
                        committed: false,
                        route: route.clone(),
                    },
                }))
            }
            RoutePhase::Measuring => {
                if !state
                    .waiters
                    .iter()
                    .any(|waiter| waiter.will_wake(context.waker()))
                {
                    state.waiters.push(context.waker().clone());
                }
                Poll::Pending
            }
            RoutePhase::Ready => Poll::Ready(Ok(RouteExecution::Optimal(
                state.environment.clone(),
            ))),
            RoutePhase::Failed => Poll::Ready(Err(Error::InvalidData(
                format_args!("PolyASM route measurement failed"),
            ))),
        }
    })
    .await
}

impl Engine {
    /// Creates a new [`WorkModule`] with given file.
    pub(crate) fn load(&self, filename: &PathBuf) -> Result<WorkModule> {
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
        let environment =
            map_result(local_host_bound_environment(self.workload))?;

        // parse the manifest
        let route: HttpRoutePatternOwned =
            module.get(WORK, &environment)?.instantiate()?.manifest()?;
        let placement = Arc::new(Mutex::new(RoutePlacement::new(environment)));

        // create a handler
        #[cfg(feature = "tracing")]
        let key = filename.to_string();
        let handler = move || {
            #[cfg(feature = "tracing")]
            ::tracing::debug!("Created a new handler instance: {key}");

            // Each worker lazily caches only the post-measurement optimum.
            let module = module.clone();
            let placement = placement.clone();
            let work = Rc::new(RefCell::new(None));

            // delegate
            Some(move |handle: HttpHandle| {
                let module = module.clone();
                let placement = placement.clone();
                let work = work.clone();
                async move {
                    match placement_for_request(placement).await? {
                        RouteExecution::Measure { environment, lease } => {
                            measure_route(&module, environment, lease, handle)
                                .await
                        }
                        RouteExecution::Optimal(environment) => {
                            execute_optimal(
                                &module,
                                &environment,
                                &work,
                                handle,
                            )
                            .await
                        }
                    }
                }
            })
        };

        // register
        let key = filename.clone();
        server.register(key, route, handler).await?;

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
pub(crate) struct WorkModule {
    engine: Engine,
    module: PolyasmWorkModule<UnsupportedPortableHost>,
}

impl WorkModule {
    /// Creates a new [`WorkTemplate`] with its own numeric host provider.
    pub(crate) fn get(
        &self,
        id: u32,
        environment: &PlacementEnvironment,
    ) -> Result<WorkTemplate> {
        // SAFETY: This provider is a factory for the fixed-memory work the
        // returned template instantiates. Every call and finalization it
        // performs belongs to that work, inside this active runtime.
        let abi = unsafe { LinkedWorkCoreAbi::new_for_work() };
        let host = BudgetedCorePortableHost::with_abi(
            abi,
            self.engine.workload.input_bytes_per_query,
            self.engine.workload.output_bytes_per_query,
        )?;
        let module = map_result(
            self.module
                .clone()
                .with_placement_environment(environment.clone())
                .with_host(host),
        )?;
        Ok(WorkTemplate {
            engine: self.engine,
            template: map_result(module.get(id))?,
        })
    }
}

/// A reusable PolyASM guest-work template.
pub(crate) struct WorkTemplate {
    engine: Engine,
    template: PolyasmWorkTemplate<WorkHost>,
}

impl WorkTemplate {
    /// Creates one work over a newly allocated, permanently fixed memory.
    pub(crate) fn instantiate(&self) -> Result<PolyasmWork<WorkHost>> {
        map_result(self.template.instantiate_with_workload_and_demand(
            self.engine.workload,
            self.engine.demand,
        ))
    }

    /// Creates the disposable full-lifecycle lane-measurement work.
    fn instantiate_for_lane_measurement(
        &self,
    ) -> Result<PolyasmWork<WorkHost>> {
        map_result(self.template.instantiate_for_lane_measurement(
            self.engine.workload,
            self.engine.demand,
            monotonic_ns,
        ))
    }
}

type TypedHttpWork = TypedGuestWork<(Arch,), (), PolyasmWork<WorkHost>>;

struct HandlerWork {
    phy: *mut LazyHttpHandle<Arch>,
    virt: u32,
    work: TypedHttpWork,
}

impl HandlerWork {
    fn from_work(work: PolyasmWork<WorkHost>) -> Result<Self> {
        let mut work: TypedHttpWork = work.typed()?;
        let (virt, phy) =
            map_result(work.alloc_uninit::<LazyHttpHandle<Arch>>())?;
        Ok(Self { phy, virt, work })
    }

    fn optimal(template: &WorkTemplate) -> Result<Self> {
        Self::from_work(template.instantiate()?)
    }

    fn measurement(template: &WorkTemplate) -> Result<Self> {
        Self::from_work(template.instantiate_for_lane_measurement()?)
    }

    fn attach(&mut self, handle: &mut HttpHandle) {
        // SAFETY: `phy` names this work's validated fixed-memory allocation,
        // and the request handle is cloned before the guest begins.
        unsafe { self.phy.as_mut_unchecked().clone_from(handle) };
    }
}

async fn measure_route(
    module: &WorkModule,
    mut environment: PlacementEnvironment,
    lease: MeasurementLease,
    mut handle: HttpHandle,
) -> Result<()> {
    let template = module.get(WORK, &environment)?;
    let mut handler = HandlerWork::measurement(&template)?;
    handler.attach(&mut handle);
    begin(&mut handler.work, module.engine.workload)?;
    let virt = handler.virt;
    (handler.work)(virt).await?;
    let measured = map_result(handler.work.complete_lane_measurement())?;
    map_result(publish_lane_measurements(&mut environment, &measured))?;
    lease.commit(environment)
}

async fn execute_optimal(
    module: &WorkModule,
    environment: &PlacementEnvironment,
    slot: &Rc<RefCell<Option<HandlerWork>>>,
    mut handle: HttpHandle,
) -> Result<()> {
    if slot.borrow().is_none() {
        let template = module.get(WORK, environment)?;
        *slot.borrow_mut() = Some(HandlerWork::optimal(&template)?);
    }
    let result = async {
        let mut cached = slot.borrow_mut();
        let handler = cached.as_mut().ok_or_else(|| {
            Error::InvalidData(format_args!(
                "PolyASM optimal handler cache is empty"
            ))
        })?;
        handler.attach(&mut handle);
        begin(&mut handler.work, module.engine.workload)?;
        let virt = handler.virt;
        (handler.work)(virt).await?;
        complete(&mut handler.work)
    }
    .await;
    if result.is_err() {
        slot.borrow_mut().take();
    }
    result
}

/// Opens one request envelope over a work reused by the previous request.
fn begin(work: &mut PolyasmWork<WorkHost>, workload: Workload) -> Result<()> {
    work.host_mut().try_reset_request(
        workload.input_bytes_per_query,
        workload.output_bytes_per_query,
    )
}

/// Finalizes one completed request on its own committed optimal plan.
fn complete(work: &mut PolyasmWork<WorkHost>) -> Result<()> {
    // finalize the real Dealloc before the committed plan is read
    map_result(work.complete_execution())?;
    if !work
        .placement_evidence()
        .is_some_and(|placement| placement.optimal)
    {
        bail!(InvalidData, "PolyASM request ran on a non-optimal plan")
    }
    Ok(())
}
