use core::sync::atomic::{AtomicBool, Ordering};
use std::{
    cell::RefCell,
    collections::BTreeSet,
    fs,
    future::poll_fn,
    mem,
    os::{fd::FromRawFd, unix::fs::FileExt},
    path::{Component, Path as StdPath},
    rc::Rc,
    sync::{Arc, Mutex},
    task::{Poll, Waker},
};

use clap::Parser;
use polyasm_host::{
    BudgetedCorePortableHost, CoreAbi, LinkedWorkCoreAbi, map_result,
};
use polyasm_runtime::{
    AUTO_FPGA_TARGET, AUTO_VERILOG_EMULATOR_DEVICE, Limits, ModuleDigest,
    PolyasmWork, PolyasmWorkModule, PolyasmWorkTemplate, PortableGuestMemory,
    UnsupportedPortableHost, WorkDemand, WorkExecutionEvidence,
    WorkOutputIdentity, WorkSelectedExecutionEngine, WorkSelectedOutputReceipt,
    Workload, local_host_bound_environment,
    polyasm::polyasm_format::{syscall::Id, work},
    polyasm_compiler::{
        ActivationIdentity, CandidateAvailability, CandidateAvailabilityReason,
        ExecutionLane, environment::PlacementEnvironment, target::Target,
    },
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
use wasm_direct_s3v4::payload_hash;

use super::{HttpRouter, NAME, NAMESPACE, evidence};

type Arch = u32;

/// The numeric host provider bound to one fixed-memory guest work.
type WorkHost = BudgetedCorePortableHost<RecordingCoreAbi>;

fn monotonic_ns() -> polyasm_runtime::Result<u64> {
    polyasm_runtime::linux::monotonic_ns().map_err(|_| {
        polyasm_runtime::Error::new(
            polyasm_runtime::ErrorKind::MemoryUnavailable,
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
const WORK: u32 = work::compiler_id(NAMESPACE, NAME);

/// A global PolyASM work engine builder.
///
/// Every boundary is a required operator limit, not an inferred measurement:
/// a service that cannot name its envelope cannot be admitted.
#[derive(Debug, Parser)]
#[group(skip)]
pub(super) struct EngineBuilder {
    /// Expected status for untagged paper-campaign requests.
    #[arg(
        long = "polyasm-default-expected-status",
        env = "POLYASM_DEFAULT_EXPECTED_STATUS",
        value_name = "STATUS"
    )]
    default_expected_status: Option<u16>,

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
            default_expected_status,
            max_heap_alloc_calls,
            max_heap_dealloc_calls,
            max_input_bytes,
            max_output_bytes,
            max_poll_calls,
        } = self;

        // validate
        if default_expected_status
            .is_some_and(|status| !(100..=599).contains(&status))
            || max_heap_alloc_calls == 0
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
            default_expected_status,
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
    default_expected_status: Option<u16>,
    demand: WorkDemand,
    limits: Limits,
    workload: Workload,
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
    tagged: bool,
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
            RoutePhase::Unmeasured if tagged => {
                Poll::Ready(Err(Error::InvalidData(format_args!(
                    "tagged PolyASM request arrived before route measurement"
                ))))
            }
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
        let environment =
            map_result(local_host_bound_environment(self.workload))?;

        // parse the manifest
        let route: HttpRoutePatternOwned = module
            .get(WORK, &environment)?
            .instantiate()?
            .0
            .manifest()?;
        let placement = Arc::new(Mutex::new(RoutePlacement::new(environment)));

        // create a handler
        #[cfg(feature = "tracing")]
        let key = filename.to_string();
        let engine = *self;
        let report = Arc::new(Report {
            cells: Mutex::new(BTreeSet::new()),
            module: module_name(&filename),
            reported: AtomicBool::new(false),
        });
        let handler = move || {
            #[cfg(feature = "tracing")]
            ::tracing::debug!("Created a new handler instance: {key}");

            // Each worker lazily caches only the post-measurement optimum.
            let module = module.clone();
            let placement = placement.clone();
            let report = report.clone();
            let work = Rc::new(RefCell::new(None));

            // delegate
            Some(move |handle: HttpHandle| {
                let request = RequestEvidence::from_handle(
                    &handle,
                    engine.default_expected_status,
                );
                let module = module.clone();
                let placement = placement.clone();
                let report = report.clone();
                let work = work.clone();
                async move {
                    let request = request?;
                    let tagged = request.cell != "-";
                    match placement_for_request(placement, tagged).await? {
                        RouteExecution::Measure { environment, lease } => {
                            measure_route(
                                &module,
                                environment,
                                lease,
                                handle,
                                &request,
                            )
                            .await
                        }
                        RouteExecution::Optimal(environment) => {
                            execute_optimal(
                                &module,
                                &environment,
                                &work,
                                handle,
                                &report,
                                &request,
                            )
                            .await
                        }
                    }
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

/// Request-local bytes sent by one guest HTTP response.
#[derive(Debug)]
struct ResponseRecorder {
    destination: Option<i32>,
    max_bytes: u64,
    sent: Vec<u8>,
}

impl ResponseRecorder {
    fn begin(&mut self) {
        self.destination = None;
        self.sent.clear();
    }

    fn validate_append(
        &self,
        destination: i32,
        count: usize,
        function: u32,
        pc: u32,
    ) -> polyasm_runtime::Result<()> {
        if destination < 0
            || self
                .destination
                .is_some_and(|recorded| recorded != destination)
        {
            return Err(polyasm_runtime::Error::new(
                polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        }
        let length = self.sent.len().checked_add(count).ok_or_else(|| {
            polyasm_runtime::Error::new(
                polyasm_runtime::ErrorKind::NumericOverflow,
                function,
                pc,
            )
        })?;
        if u64::try_from(length).map_or(true, |length| length > self.max_bytes)
        {
            return Err(polyasm_runtime::Error::new(
                polyasm_runtime::ErrorKind::InvalidArgument,
                function,
                pc,
            ));
        }
        Ok(())
    }

    fn record(
        &mut self,
        destination: i32,
        bytes: &[u8],
        function: u32,
        pc: u32,
    ) -> polyasm_runtime::Result<()> {
        self.validate_append(destination, bytes.len(), function, pc)?;
        self.destination = Some(destination);
        self.sent.extend_from_slice(bytes);
        Ok(())
    }

    fn owns_destination(&self, destination: i32) -> bool {
        self.destination == Some(destination)
    }

    fn take(&mut self) -> Result<ResponseObservation> {
        self.destination = None;
        let response = core::mem::take(&mut self.sent);
        response_observation(&response)
    }
}

/// Linked core provider that observes, but never replaces, guest sends.
#[derive(Debug)]
struct RecordingCoreAbi {
    inner: LinkedWorkCoreAbi,
    response: Rc<RefCell<ResponseRecorder>>,
}

impl Clone for RecordingCoreAbi {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            response: self.response.clone(),
        }
    }
}

impl CoreAbi for RecordingCoreAbi {
    fn call(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        function: u32,
        pc: u32,
    ) -> polyasm_runtime::Result<u64> {
        let sent = match id {
            Id::SocketSendRaw => {
                let [_ret_offset, src_offset, destination, count, _nonblock] =
                    args
                else {
                    return Err(runtime_failure(
                        polyasm_runtime::ErrorKind::InvalidArgument,
                        function,
                        pc,
                    ));
                };
                let destination = response_fd(*destination, function, pc)?;
                let count = response_count(*count, function, pc)?;
                self.response.borrow().validate_append(
                    destination,
                    count,
                    function,
                    pc,
                )?;
                Some((
                    destination,
                    memory.read(*src_offset, count, function, pc)?.to_vec(),
                ))
            }
            Id::PipeCopyPiped => {
                let [
                    _ret_offset,
                    source,
                    source_offset,
                    destination,
                    _destination_offset,
                    count,
                ] = args
                else {
                    return Err(runtime_failure(
                        polyasm_runtime::ErrorKind::InvalidArgument,
                        function,
                        pc,
                    ));
                };
                let destination = response_fd(*destination, function, pc)?;
                if self.response.borrow().owns_destination(destination) {
                    let source = response_fd(*source, function, pc)?;
                    let count = response_count(*count, function, pc)?;
                    self.response.borrow().validate_append(
                        destination,
                        count,
                        function,
                        pc,
                    )?;
                    Some((
                        destination,
                        read_file_range(
                            source,
                            *source_offset as i64,
                            count,
                            function,
                            pc,
                        )?,
                    ))
                } else {
                    None
                }
            }
            _ => None,
        };
        let result =
            CoreAbi::call(&mut self.inner, id, args, memory, function, pc)?;
        if let Some((destination, sent)) = sent {
            self.response.borrow_mut().record(
                destination,
                &sent,
                function,
                pc,
            )?;
        }
        Ok(result)
    }

    #[inline]
    fn finalize_work(
        &mut self,
        cancelled: bool,
    ) -> polyasm_runtime::Result<()> {
        CoreAbi::finalize_work(&mut self.inner, cancelled)
    }

    #[inline]
    fn supports(&self, id: Id) -> bool {
        CoreAbi::supports(&self.inner, id)
    }
}

fn runtime_failure(
    kind: polyasm_runtime::ErrorKind,
    function: u32,
    pc: u32,
) -> polyasm_runtime::Error {
    polyasm_runtime::Error::new(kind, function, pc)
}

fn response_fd(
    value: u64,
    function: u32,
    pc: u32,
) -> polyasm_runtime::Result<i32> {
    u32::try_from(value).map(|value| value as i32).map_err(|_| {
        runtime_failure(
            polyasm_runtime::ErrorKind::InvalidArgument,
            function,
            pc,
        )
    })
}

fn response_count(
    value: u64,
    function: u32,
    pc: u32,
) -> polyasm_runtime::Result<usize> {
    usize::try_from(value).map_err(|_| {
        runtime_failure(
            polyasm_runtime::ErrorKind::NumericOverflow,
            function,
            pc,
        )
    })
}

fn read_file_range(
    source: i32,
    source_offset: i64,
    count: usize,
    function: u32,
    pc: u32,
) -> polyasm_runtime::Result<Vec<u8>> {
    let source_offset = u64::try_from(source_offset).map_err(|_| {
        runtime_failure(
            polyasm_runtime::ErrorKind::InvalidArgument,
            function,
            pc,
        )
    })?;
    if source < 0 {
        return Err(runtime_failure(
            polyasm_runtime::ErrorKind::InvalidArgument,
            function,
            pc,
        ));
    }

    // SAFETY: `dup` accepts any integer descriptor and either returns a fresh
    // descriptor owned by this call or reports failure without dereferencing
    // it.
    let duplicate = unsafe { libc::dup(source) };
    if duplicate < 0 {
        return Err(runtime_failure(
            polyasm_runtime::ErrorKind::Trap,
            function,
            pc,
        ));
    }
    // SAFETY: a successful `dup` returned one fresh descriptor whose ownership
    // is transferred exactly once to `File` here.
    let file = unsafe { fs::File::from_raw_fd(duplicate) };
    let mut bytes = vec![0; count];
    file.read_exact_at(&mut bytes, source_offset).map_err(|_| {
        runtime_failure(polyasm_runtime::ErrorKind::Trap, function, pc)
    })?;
    Ok(bytes)
}

#[derive(Debug)]
struct ResponseObservation {
    body: Vec<u8>,
    status: u16,
}

fn response_observation(response: &[u8]) -> Result<ResponseObservation> {
    let header_end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| {
            Error::InvalidData(format_args!(
                "PolyASM response has no header boundary"
            ))
        })?;
    let line_end = response[..header_end]
        .windows(2)
        .position(|window| window == b"\r\n")
        .unwrap_or(header_end);
    let line = core::str::from_utf8(&response[..line_end]).map_err(|_| {
        Error::InvalidData(format_args!(
            "PolyASM response status line is not UTF-8"
        ))
    })?;
    let value = line
        .strip_prefix("HTTP/1.1 ")
        .and_then(|line| line.get(..3))
        .filter(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|status| (100..=599).contains(status))
        .ok_or_else(|| {
            Error::InvalidData(format_args!(
                "PolyASM response has a noncanonical status line"
            ))
        })?;
    if line.as_bytes().get(12).is_some_and(|byte| *byte != b' ') {
        bail!(InvalidData, "PolyASM response status code is not delimited")
    }
    let headers = if line_end == header_end {
        &[][..]
    } else {
        &response[line_end + 2..header_end]
    };
    let (chunked, content_length) = response_framing(headers)?;
    if chunked && content_length.is_some() {
        bail!(InvalidData, "PolyASM response has conflicting framing")
    }
    let framed_body = &response[header_end + 4..];
    let body = if chunked {
        decode_chunked(framed_body)?
    } else {
        if content_length.is_some_and(|length| length != framed_body.len()) {
            bail!(InvalidData, "PolyASM response content length differs")
        }
        framed_body.to_vec()
    };
    Ok(ResponseObservation {
        body,
        status: value,
    })
}

fn response_framing(headers: &[u8]) -> Result<(bool, Option<usize>)> {
    let mut chunked = None;
    let mut content_length = None;
    let mut remaining = headers;
    while !remaining.is_empty() {
        let end = remaining
            .windows(2)
            .position(|window| window == b"\r\n")
            .unwrap_or(remaining.len());
        let line = &remaining[..end];
        remaining = if end == remaining.len() {
            &[]
        } else {
            &remaining[end + 2..]
        };
        let separator =
            line.iter().position(|byte| *byte == b':').ok_or_else(|| {
                Error::InvalidData(format_args!(
                    "PolyASM response has a malformed header"
                ))
            })?;
        let name = &line[..separator];
        let value = line[separator + 1..].trim_ascii();
        if name.eq_ignore_ascii_case(b"transfer-encoding") {
            if chunked.is_some() || !value.eq_ignore_ascii_case(b"chunked") {
                bail!(InvalidData, "PolyASM response transfer encoding differs")
            }
            chunked = Some(true);
        } else if name.eq_ignore_ascii_case(b"content-length") {
            if content_length.is_some()
                || value.is_empty()
                || !value.iter().all(u8::is_ascii_digit)
            {
                bail!(InvalidData, "PolyASM response content length is invalid")
            }
            content_length = Some(parse_decimal(value)?);
        }
    }
    Ok((chunked.unwrap_or(false), content_length))
}

fn parse_decimal(value: &[u8]) -> Result<usize> {
    value.iter().try_fold(0usize, |number, byte| {
        number
            .checked_mul(10)
            .and_then(|number| number.checked_add(usize::from(*byte - b'0')))
            .ok_or_else(|| {
                Error::InvalidData(format_args!(
                    "PolyASM response content length overflowed"
                ))
            })
    })
}

fn decode_chunked(mut encoded: &[u8]) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line_end = encoded
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or_else(|| {
                Error::InvalidData(format_args!(
                    "PolyASM chunk has no size boundary"
                ))
            })?;
        let size = &encoded[..line_end];
        if size.is_empty() || !size.iter().all(u8::is_ascii_hexdigit) {
            bail!(InvalidData, "PolyASM chunk size is invalid")
        }
        let length = size.iter().try_fold(0usize, |number, byte| {
            let digit = match *byte {
                b'0'..=b'9' => usize::from(*byte - b'0'),
                b'a'..=b'f' => usize::from(*byte - b'a') + 10,
                b'A'..=b'F' => usize::from(*byte - b'A') + 10,
                _ => unreachable!("chunk digits were validated"),
            };
            number
                .checked_mul(16)
                .and_then(|number| number.checked_add(digit))
                .ok_or_else(|| {
                    Error::InvalidData(format_args!(
                        "PolyASM chunk size overflowed"
                    ))
                })
        })?;
        encoded = &encoded[line_end + 2..];
        if length == 0 {
            if encoded != b"\r\n" {
                bail!(InvalidData, "PolyASM chunk terminator differs")
            }
            return Ok(body);
        }
        let end = length.checked_add(2).ok_or_else(|| {
            Error::InvalidData(format_args!("PolyASM chunk length overflowed"))
        })?;
        let chunk = encoded.get(..length).ok_or_else(|| {
            Error::InvalidData(format_args!("PolyASM chunk body is truncated"))
        })?;
        if encoded.get(length..end) != Some(b"\r\n".as_slice()) {
            bail!(InvalidData, "PolyASM chunk body is not delimited")
        }
        body.extend_from_slice(chunk);
        encoded = &encoded[end..];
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
    fn get(
        &self,
        id: u32,
        environment: &PlacementEnvironment,
    ) -> Result<WorkTemplate> {
        // SAFETY: This provider is a factory for the fixed-memory work the
        // returned template instantiates. Every call and finalization it
        // performs belongs to that work, inside this active runtime.
        let response = Rc::new(RefCell::new(ResponseRecorder {
            destination: None,
            max_bytes: self.engine.workload.output_bytes_per_query,
            sent: Vec::new(),
        }));
        let abi = RecordingCoreAbi {
            // SAFETY: inherited by this provider factory.
            inner: unsafe { LinkedWorkCoreAbi::new_for_work() },
            response: response.clone(),
        };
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
            response,
            template: map_result(module.get(id))?,
        })
    }
}

/// A reusable PolyASM guest-work template.
struct WorkTemplate {
    engine: Engine,
    response: Rc<RefCell<ResponseRecorder>>,
    template: PolyasmWorkTemplate<WorkHost>,
}

impl WorkTemplate {
    /// Creates one work over a newly allocated, permanently fixed memory.
    fn instantiate(
        &self,
    ) -> Result<(PolyasmWork<WorkHost>, Rc<RefCell<ResponseRecorder>>)> {
        Ok((
            map_result(self.template.instantiate_with_workload_and_demand(
                self.engine.workload,
                self.engine.demand,
            ))?,
            self.response.clone(),
        ))
    }

    /// Creates the disposable full-lifecycle lane-measurement work.
    fn instantiate_for_lane_measurement(
        &self,
    ) -> Result<(PolyasmWork<WorkHost>, Rc<RefCell<ResponseRecorder>>)> {
        Ok((
            map_result(self.template.instantiate_for_lane_measurement(
                self.engine.workload,
                self.engine.demand,
                monotonic_ns,
            ))?,
            self.response.clone(),
        ))
    }
}

type TypedHttpWork = TypedGuestWork<(Arch,), (), PolyasmWork<WorkHost>>;

struct HandlerWork {
    phy: *mut LazyHttpHandle<Arch>,
    response: Rc<RefCell<ResponseRecorder>>,
    virt: u32,
    work: TypedHttpWork,
}

impl HandlerWork {
    fn from_parts(
        parts: (PolyasmWork<WorkHost>, Rc<RefCell<ResponseRecorder>>),
    ) -> Result<Self> {
        let (work, response) = parts;
        let mut work: TypedHttpWork = work.typed()?;
        let (virt, phy) =
            map_result(work.alloc_uninit::<LazyHttpHandle<Arch>>())?;
        Ok(Self {
            phy,
            response,
            virt,
            work,
        })
    }

    fn optimal(template: &WorkTemplate) -> Result<Self> {
        Self::from_parts(template.instantiate()?)
    }

    fn measurement(template: &WorkTemplate) -> Result<Self> {
        Self::from_parts(template.instantiate_for_lane_measurement()?)
    }

    fn attach(&mut self, handle: &mut HttpHandle) {
        // SAFETY: `phy` names this work's validated fixed-memory allocation,
        // and the request handle is cloned before the guest begins.
        unsafe { self.phy.as_mut_unchecked().clone_from(handle) };
    }
}

fn require_measurement_response(
    response: Option<VerifiedResponse>,
) -> Result<()> {
    let response = response.ok_or_else(|| {
        Error::InvalidData(format_args!(
            "PolyASM route measurement has no independent response oracle"
        ))
    })?;
    if response.output != response.oracle {
        bail!(InvalidData, "PolyASM route measurement response differs")
    }
    Ok(())
}

async fn measure_route(
    module: &WorkModule,
    mut environment: PlacementEnvironment,
    lease: MeasurementLease,
    mut handle: HttpHandle,
    request: &RequestEvidence,
) -> Result<()> {
    let template = module.get(WORK, &environment)?;
    let mut handler = HandlerWork::measurement(&template)?;
    handler.attach(&mut handle);
    begin(
        &mut handler.work,
        &handler.response,
        module.engine.workload,
        request.expected_status,
    )?;
    let virt = handler.virt;
    (handler.work)(virt).await?;
    require_measurement_response(verify_response(
        request,
        handler.response.borrow_mut().take()?,
    )?)?;
    let measured = map_result(handler.work.complete_lane_measurement())?;
    map_result(publish_lane_measurements(&mut environment, &measured))?;
    lease.commit(environment)
}

async fn execute_optimal(
    module: &WorkModule,
    environment: &PlacementEnvironment,
    slot: &Rc<RefCell<Option<HandlerWork>>>,
    mut handle: HttpHandle,
    report: &Report,
    request: &RequestEvidence,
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
        begin(
            &mut handler.work,
            &handler.response,
            module.engine.workload,
            request.expected_status,
        )?;
        let virt = handler.virt;
        (handler.work)(virt).await?;
        complete(&mut handler.work, &handler.response, report, request)
    }
    .await;
    if result.is_err() {
        slot.borrow_mut().take();
    }
    result
}

/// One artifact's first-success publication state, shared by every worker.
#[derive(Debug)]
struct Report {
    cells: Mutex<BTreeSet<String>>,
    module: String,
    reported: AtomicBool,
}

/// One exact HTTP request identity carried into selected-plan evidence.
#[derive(Debug)]
struct RequestEvidence {
    cell: String,
    expected_response_bytes: Option<u64>,
    expected_response_sha256: Option<String>,
    expected_status: Option<u16>,
    method: String,
    target: String,
    workload: evidence::Workload,
}

impl RequestEvidence {
    fn from_handle(
        handle: &HttpHandle,
        default_expected_status: Option<u16>,
    ) -> Result<Self> {
        let tag = evidence::Tag::from_handle(handle)?;
        let expected_status =
            match handle.get_header_first("x-polyasm-expected-status") {
                Some(value) => Some(parse_status(value)?),
                None => default_expected_status,
            };
        let expected_response_bytes = handle
            .get_header_first("x-polyasm-expected-response-bytes")
            .map(parse_bytes)
            .transpose()?;
        let expected_response_sha256 = handle
            .get_header_first("x-polyasm-expected-response-sha256")
            .map(parse_sha256)
            .transpose()?;
        if expected_response_bytes.is_some()
            != expected_response_sha256.is_some()
            || expected_response_bytes.is_some() && expected_status.is_none()
        {
            bail!(InvalidInput, "incomplete PolyASM response oracle")
        }
        let target = handle.url().target().to_owned();
        if target.is_empty()
            || target
                .as_bytes()
                .iter()
                .any(|byte| byte.is_ascii_whitespace())
        {
            bail!(InvalidInput, "invalid PolyASM evidence target")
        }
        Ok(Self {
            cell: tag.cell,
            expected_response_bytes,
            expected_response_sha256,
            expected_status,
            method: handle.method().to_string(),
            target,
            workload: tag.workload,
        })
    }
}

fn parse_bytes(value: &str) -> Result<u64> {
    let bytes = value.parse::<u64>().map_err(|_| {
        Error::InvalidInput(format_args!("invalid expected response length"))
    })?;
    if value != bytes.to_string() {
        bail!(InvalidInput, "noncanonical expected response length")
    }
    Ok(bytes)
}

fn parse_sha256(value: &str) -> Result<String> {
    if value.len() != 64
        || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
        || value.bytes().any(|byte| byte.is_ascii_uppercase())
    {
        bail!(InvalidInput, "invalid expected response SHA-256")
    }
    Ok(value.into())
}

fn parse_status(value: &str) -> Result<u16> {
    let status = value.parse::<u16>().map_err(|_| {
        Error::InvalidInput(format_args!(
            "invalid PolyASM expected response status"
        ))
    })?;
    if value.len() != 3 || !(100..=599).contains(&status) {
        bail!(InvalidInput, "invalid PolyASM expected response status")
    }
    Ok(status)
}

/// Returns the inventory label, never the artifact's content identity.
fn module_name(filename: &PathBuf) -> String {
    let path: &str = filename;
    filename.file_name().unwrap_or(path).into()
}

struct VerifiedResponse {
    bytes: u64,
    oracle: WorkOutputIdentity,
    output: WorkOutputIdentity,
    sha256: String,
    status: u16,
}

fn response_descriptor(status: u16, bytes: u64, sha256: &str) -> String {
    format!("status={status};bytes={bytes};sha256={sha256}")
}

fn stored_object(target: &str) -> Result<Vec<u8>> {
    let path = target.split('?').next().unwrap_or(target).trim_matches('/');
    let (_, object) = path.split_once('/').ok_or_else(|| {
        Error::InvalidData(format_args!("S3 object response has no object key"))
    })?;
    if object.is_empty()
        || StdPath::new(object)
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        bail!(InvalidData, "S3 object response has an unsafe object key")
    }
    let mut candidates = Vec::new();
    for entry in fs::read_dir("./data/objects")? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            let candidate = entry.path().join(object);
            if candidate.is_file()
                && !candidate.symlink_metadata()?.file_type().is_symlink()
            {
                candidates.push(candidate)
            }
        }
    }
    if candidates.len() != 1 {
        bail!(
            InvalidData,
            "S3 object response has no unique stored oracle"
        )
    }
    Ok(fs::read(&candidates[0])?)
}

fn verify_response(
    request: &RequestEvidence,
    response: ResponseObservation,
) -> Result<Option<VerifiedResponse>> {
    let Some(expected_status) = request.expected_status else {
        return Ok(None);
    };
    let bytes = u64::try_from(response.body.len()).map_err(|_| {
        Error::InvalidData(format_args!("S3 response length overflowed"))
    })?;
    let sha256 = payload_hash(&response.body);
    let output = if let (Some(expected_bytes), Some(expected_sha256)) = (
        request.expected_response_bytes,
        request.expected_response_sha256.as_deref(),
    ) {
        let actual = response_descriptor(response.status, bytes, &sha256);
        let expected = response_descriptor(
            expected_status,
            expected_bytes,
            expected_sha256,
        );
        (
            WorkOutputIdentity::bytes(actual.as_bytes()),
            WorkOutputIdentity::bytes(expected.as_bytes()),
        )
    } else if request.method == "GET"
        && request.target.trim_matches('/').contains('/')
    {
        let oracle_body = stored_object(&request.target)?;
        let oracle = response_descriptor(
            expected_status,
            oracle_body.len() as u64,
            &payload_hash(&oracle_body),
        );
        let actual = response_descriptor(response.status, bytes, &sha256);
        (
            WorkOutputIdentity::bytes(actual.as_bytes()),
            WorkOutputIdentity::bytes(oracle.as_bytes()),
        )
    } else if request.method == "PUT"
        && request.target.trim_matches('/').contains('/')
    {
        let oracle =
            response_descriptor(expected_status, 0, &payload_hash(&[]));
        let actual = response_descriptor(response.status, bytes, &sha256);
        (
            WorkOutputIdentity::bytes(actual.as_bytes()),
            WorkOutputIdentity::bytes(oracle.as_bytes()),
        )
    } else {
        (
            WorkOutputIdentity::u64(u64::from(response.status)),
            WorkOutputIdentity::u64(u64::from(expected_status)),
        )
    };
    Ok(Some(VerifiedResponse {
        bytes,
        oracle: output.1,
        output: output.0,
        sha256,
        status: response.status,
    }))
}

/// Opens one request envelope over a work reused by the previous request.
fn begin(
    work: &mut PolyasmWork<WorkHost>,
    response: &RefCell<ResponseRecorder>,
    workload: Workload,
    _expected_status: Option<u16>,
) -> Result<()> {
    work.host_mut().try_reset_request(
        workload.input_bytes_per_query,
        workload.output_bytes_per_query,
    )?;
    response.borrow_mut().begin();
    Ok(())
}

/// Finalizes one completed request and publishes its selected-plan evidence.
fn complete(
    work: &mut PolyasmWork<WorkHost>,
    response: &RefCell<ResponseRecorder>,
    report: &Report,
    request: &RequestEvidence,
) -> Result<()> {
    let response = verify_response(request, response.borrow_mut().take()?)?;
    match verify(work, response) {
        Ok(Some((receipt, retained, response))) => {
            // Preserve one compact inventory row per artifact independently
            // of the request-tagged measurement row.
            if !report.reported.swap(true, Ordering::Relaxed) {
                publish(
                    &report.module,
                    "-",
                    request,
                    &response,
                    retained,
                    &receipt,
                )?
            }
            let publish_request = if request.cell == "-" {
                false
            } else {
                let mut cells = match report.cells.lock() {
                    Ok(cells) => cells,
                    Err(_) => bail!(
                        InvalidData,
                        "poisoned PolyASM evidence-cell registry"
                    ),
                };
                cells.insert(request.cell.clone())
            };
            if publish_request {
                publish(
                    &report.module,
                    &request.cell,
                    request,
                    &response,
                    retained,
                    &receipt,
                )?
            }
            Ok(())
        }
        Ok(None) => Ok(()),
        Err(error) => {
            eprintln!(
                "POLYASM_WORK_EXECUTION_ERROR workload={} \
                 module={} artifact={} work_id={WORK}",
                request.workload.as_str(),
                report.module,
                work.module_digest(),
            );
            Err(error)
        }
    }
}

struct SelectedReceipts {
    engines: [usize; 7],
    lanes: [usize; 5],
    receipts: String,
}

type CandidateInventoryKey = (
    u32,
    u32,
    Option<String>,
    ExecutionLane,
    Option<ModuleDigest>,
    u64,
    Target,
    String,
    bool,
    u8,
);

const fn candidate_reason_rank(reason: CandidateAvailabilityReason) -> u8 {
    match reason {
        CandidateAvailabilityReason::BootstrapDeferred => 0,
        CandidateAvailabilityReason::EnvironmentUnavailable => 1,
        CandidateAvailabilityReason::InternalWasm => 2,
        CandidateAvailabilityReason::MissingRuntime => 3,
        CandidateAvailabilityReason::MissingTelemetry => 4,
        CandidateAvailabilityReason::NonTransactionalRuntime => 5,
        CandidateAvailabilityReason::PortableBootstrap => 6,
        CandidateAvailabilityReason::PrepareRejected => 7,
        CandidateAvailabilityReason::Ready => 8,
    }
}

fn candidate_inventory_key(
    candidate: &CandidateAvailability,
) -> CandidateInventoryKey {
    let ActivationIdentity {
        device,
        lane,
        runtime_fingerprint,
        runtime_generation,
        target,
        transport,
    } = &candidate.activation;
    (
        candidate.function,
        candidate.block,
        device.clone(),
        *lane,
        *runtime_fingerprint,
        *runtime_generation,
        target.clone(),
        transport.clone(),
        candidate.available,
        candidate_reason_rank(candidate.reason),
    )
}

fn canonical_candidate_inventory(
    candidates: &[CandidateAvailability],
) -> Result<Vec<CandidateInventoryKey>> {
    let mut inventory = candidates
        .iter()
        .map(candidate_inventory_key)
        .collect::<Vec<_>>();
    // Candidate availability is a guest-wide multiset. Its producer order is
    // not an identity field, so compare a sorted full-field representation.
    inventory.sort_unstable();
    if inventory.windows(2).any(|pair| pair[0] == pair[1]) {
        bail!(InvalidData, "PolyASM retained candidate is duplicated")
    }
    Ok(inventory)
}

fn retained_candidate_inventories<'a>(
    inventories: impl IntoIterator<Item = &'a [CandidateAvailability]>,
) -> Result<[usize; 4]> {
    let mut inventories = inventories.into_iter();
    let Some(candidates) = inventories.next() else {
        bail!(InvalidData, "PolyASM retained candidate inventory is empty")
    };
    let canonical = canonical_candidate_inventory(candidates)?;
    for inventory in inventories {
        if canonical_candidate_inventory(inventory)? != canonical {
            bail!(
                InvalidData,
                "PolyASM retained candidate inventory changed across invocations"
            )
        }
    }

    // Every invocation carries the same complete guest-wide inventory. Count
    // exactly one copy so additional Poll calls cannot inflate these fields.
    let mut retained = [0_usize; 4];
    for candidate in candidates {
        let activation = &candidate.activation;
        let lane = match activation.lane {
            ExecutionLane::EbpfKernel
                if matches!(&activation.target, Target::Ebpf | Target::Xdp)
                    && activation.device.is_none() =>
            {
                0
            }
            ExecutionLane::EbpfUser
                if matches!(&activation.target, Target::Ebpf)
                    && activation.device.is_none() =>
            {
                1
            }
            ExecutionLane::VerilogEmulator
                if matches!(
                    &activation.target,
                    Target::Verilog(board) if board == AUTO_FPGA_TARGET
                ) && activation.device.as_deref()
                    == Some(AUTO_VERILOG_EMULATOR_DEVICE) =>
            {
                2
            }
            ExecutionLane::Wasm
                if matches!(&activation.target, Target::Wasm)
                    && activation.device.is_none() =>
            {
                3
            }
            ExecutionLane::EbpfKernel
            | ExecutionLane::EbpfUser
            | ExecutionLane::VerilogEmulator
            | ExecutionLane::Wasm => bail!(
                InvalidData,
                "PolyASM retained candidate has incoherent provenance"
            ),
            ExecutionLane::VerilogDevice | ExecutionLane::OtherDevice => {
                continue;
            }
        };
        let Some(count) = retained[lane].checked_add(1) else {
            bail!(InvalidData, "PolyASM retained count overflowed")
        };
        retained[lane] = count;
    }
    if retained.contains(&0) {
        bail!(
            InvalidData,
            "PolyASM artifact inventory lacks four-lane candidate coverage"
        )
    }
    Ok(retained)
}

fn retained_candidates(evidence: &WorkExecutionEvidence) -> Result<[usize; 4]> {
    retained_candidate_inventories(
        evidence
            .invocations()
            .iter()
            .map(|invocation| invocation.candidate_availability()),
    )
}

fn selected_receipts(
    receipt: &WorkSelectedOutputReceipt,
) -> Result<SelectedReceipts> {
    if receipt.executions().is_empty() {
        bail!(InvalidData, "PolyASM selected receipt is empty")
    }
    let mut lanes = [0_usize; 5];
    let mut engines = [0_usize; 7];
    let mut tokens = Vec::with_capacity(receipt.executions().len());
    for (index, selected) in receipt.executions().iter().enumerate() {
        let Ok(expected_sequence) = u64::try_from(index) else {
            bail!(InvalidData, "PolyASM completion order overflowed")
        };
        if selected.completion_sequence() != expected_sequence {
            bail!(InvalidData, "PolyASM completion order is not canonical")
        }
        let event = selected.event();
        let (lane_index, lane) = match (
            event.activation.lane,
            &event.activation.target,
            event.activation.device.as_deref(),
        ) {
            (ExecutionLane::EbpfKernel, Target::Ebpf | Target::Xdp, None) => {
                (0, "ebpf-kernel")
            }
            (ExecutionLane::EbpfUser, Target::Ebpf, None) => (1, "ebpf-user"),
            (
                ExecutionLane::VerilogEmulator,
                Target::Verilog(board),
                Some(AUTO_VERILOG_EMULATOR_DEVICE),
            ) if board == AUTO_FPGA_TARGET => (2, "verilog-emulator"),
            (ExecutionLane::Wasm, Target::Wasm, None) => (3, "wasm"),
            (ExecutionLane::OtherDevice, Target::Native(_), None) => {
                (4, "native")
            }
            _ => bail!(InvalidData, "PolyASM selected lane is incoherent"),
        };
        let target = match &event.activation.target {
            Target::Ebpf => String::from("ebpf"),
            Target::Xdp => String::from("xdp"),
            Target::Wasm => String::from("wasm"),
            Target::Verilog(board) if board == AUTO_FPGA_TARGET => {
                format!("verilog-{AUTO_FPGA_TARGET}")
            }
            Target::Native(architecture) => {
                format!("native-{}", architecture.cranelift_name())
            }
            _ => bail!(InvalidData, "PolyASM selected target is unsupported"),
        };
        let (engine_index, engine) = match selected.engine() {
            WorkSelectedExecutionEngine::EbpfKernel => match &event.target {
                Target::Ebpf => (0, "kernel-ebpf"),
                Target::Xdp => (1, "kernel-xdp"),
                _ => bail!(InvalidData, "PolyASM kernel engine changed target"),
            },
            WorkSelectedExecutionEngine::EbpfUser => (2, "user-ebpf"),
            WorkSelectedExecutionEngine::VerilogEmulator => {
                (3, "verilog-emulator")
            }
            WorkSelectedExecutionEngine::InternalWasm => (4, "internal-wasm"),
            WorkSelectedExecutionEngine::PolyasmMachine => {
                (5, "polyasm-machine")
            }
            WorkSelectedExecutionEngine::Native => (6, "native"),
        };
        let Some(lane_count) = lanes[lane_index].checked_add(1) else {
            bail!(InvalidData, "PolyASM selected lane count overflowed")
        };
        lanes[lane_index] = lane_count;
        let Some(engine_count) = engines[engine_index].checked_add(1) else {
            bail!(InvalidData, "PolyASM actual engine count overflowed")
        };
        engines[engine_index] = engine_count;
        let identity = selected.identity();
        tokens.push(format!(
            "{lane}:{target}:{engine}:{}:{}:{}:{}",
            identity.invocation_id,
            identity.plan_epoch,
            identity.region_sequence,
            selected.completion_sequence(),
        ));
    }
    Ok(SelectedReceipts {
        engines,
        lanes,
        receipts: tokens.join(","),
    })
}

/// Verifies one finalized request against its own committed optimal plan.
fn verify(
    work: &mut PolyasmWork<WorkHost>,
    response: Option<VerifiedResponse>,
) -> Result<Option<(WorkSelectedOutputReceipt, [usize; 4], VerifiedResponse)>> {
    // finalize the real Dealloc before any evidence is read
    map_result(work.complete_execution())?;

    // the join is meaningless unless the committed plan is a proved optimum
    let evidence = work.execution_evidence();
    let artifact = evidence.module_digest();
    if artifact == ModuleDigest::ZERO || artifact != work.module_digest() {
        bail!(InvalidData, "PolyASM loaded-module receipt is invalid")
    }
    if !work
        .placement_evidence()
        .is_some_and(|placement| placement.optimal)
    {
        bail!(InvalidData, "PolyASM request ran on a non-optimal plan")
    }

    let Some(response) = response else {
        return Ok(None);
    };
    let receipt = map_result(
        evidence
            .verify_selected_output_oracle(response.output, response.oracle),
    )?;
    if receipt.module_digest() != artifact {
        bail!(InvalidData, "PolyASM response receipt changed loaded bytes")
    }
    // The typed receipt above verifies every invocation before the complete
    // artifact-wide candidate inventory is compared and counted exactly once.
    let retained = retained_candidates(&evidence)?;
    Ok(Some((receipt, retained, response)))
}

/// Writes one artifact's verified selected-plan record.
fn publish(
    module: &str,
    cell: &str,
    request: &RequestEvidence,
    response: &VerifiedResponse,
    retained: [usize; 4],
    receipt: &WorkSelectedOutputReceipt,
) -> Result<()> {
    let selected = selected_receipts(receipt)?;
    eprintln!(
        "POLYASM_WORK_EXECUTION workload={} module={module} \
         artifact={} work_id={WORK} receipts={} \
         schema=selected-plan-v7 integrity=verified cell={} method={} \
         target={} status={} response_bytes={} response_sha256={} \
         plan_optimal=true selected_lane_ebpf_kernel_completed={} \
         selected_lane_ebpf_user_completed={} \
         selected_lane_verilog_emulator_completed={} \
         selected_lane_wasm_completed={} selected_lane_native_completed={} \
         actual_engine_kernel_ebpf_completed={} \
         actual_engine_kernel_xdp_completed={} \
         actual_engine_user_ebpf_completed={} \
         actual_engine_verilog_emulator_completed={} \
         actual_engine_internal_wasm_completed={} \
         actual_engine_polyasm_machine_completed={} \
         actual_engine_native_completed={} \
         candidate_ebpf_kernel_retained={} candidate_ebpf_user_retained={} \
         candidate_verilog_emulator_retained={} candidate_wasm_retained={} \
         output_identity={} oracle_identity={}",
        request.workload.as_str(),
        receipt.module_digest(),
        &selected.receipts,
        cell,
        request.method,
        request.target,
        response.status,
        response.bytes,
        response.sha256,
        selected.lanes[0],
        selected.lanes[1],
        selected.lanes[2],
        selected.lanes[3],
        selected.lanes[4],
        selected.engines[0],
        selected.engines[1],
        selected.engines[2],
        selected.engines[3],
        selected.engines[4],
        selected.engines[5],
        selected.engines[6],
        retained[0],
        retained[1],
        retained[2],
        retained[3],
        receipt.output(),
        receipt.oracle(),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::Future, task::Context};

    fn route() -> Arc<Mutex<RoutePlacement>> {
        Arc::new(Mutex::new(RoutePlacement::new(
            local_host_bound_environment(Workload::queries(1)).unwrap(),
        )))
    }

    fn poll_placement(
        route: Arc<Mutex<RoutePlacement>>,
        tagged: bool,
    ) -> Poll<Result<RouteExecution>> {
        let mut future = Box::pin(placement_for_request(route, tagged));
        let mut context = Context::from_waker(Waker::noop());
        future.as_mut().poll(&mut context)
    }

    fn request(hash: &str) -> RequestEvidence {
        RequestEvidence {
            cell: "cell".into(),
            expected_response_bytes: Some(4),
            expected_response_sha256: Some(hash.into()),
            expected_status: Some(200),
            method: "GET".into(),
            target: "/bucket/object".into(),
            workload: evidence::Workload::S3,
        }
    }

    fn retained_inventory() -> Vec<CandidateAvailability> {
        let candidate =
            |function, lane, target, device: Option<&str>, reason| {
                CandidateAvailability {
                    activation: ActivationIdentity {
                        device: device.map(String::from),
                        lane,
                        runtime_fingerprint: Some(ModuleDigest::from_words(
                            [u64::from(function) + 1; 4],
                        )),
                        runtime_generation: 2,
                        target,
                        transport: format!("test-candidate-{function}"),
                    },
                    available: true,
                    block: function + 10,
                    function,
                    reason,
                }
            };
        vec![
            candidate(
                0,
                ExecutionLane::EbpfKernel,
                Target::Ebpf,
                None,
                CandidateAvailabilityReason::Ready,
            ),
            candidate(
                1,
                ExecutionLane::EbpfUser,
                Target::Ebpf,
                None,
                CandidateAvailabilityReason::Ready,
            ),
            candidate(
                2,
                ExecutionLane::VerilogEmulator,
                Target::Verilog(AUTO_FPGA_TARGET.into()),
                Some(AUTO_VERILOG_EMULATOR_DEVICE),
                CandidateAvailabilityReason::Ready,
            ),
            candidate(
                3,
                ExecutionLane::Wasm,
                Target::Wasm,
                None,
                CandidateAvailabilityReason::InternalWasm,
            ),
        ]
    }

    #[test]
    fn retained_counts_ignore_inventory_order_and_repeated_polls() {
        let inventory = retained_inventory();
        let mut reordered = inventory.clone();
        reordered.reverse();
        let once =
            retained_candidate_inventories([inventory.as_slice()]).unwrap();
        let repeated = retained_candidate_inventories([
            inventory.as_slice(),
            reordered.as_slice(),
            inventory.as_slice(),
            reordered.as_slice(),
        ])
        .unwrap();
        assert_eq!(once, [1, 1, 1, 1]);
        assert_eq!(repeated, once);
    }

    #[test]
    fn retained_inventory_rejects_duplicate_omission_and_drift() {
        let inventory = retained_inventory();

        let mut duplicate = inventory.clone();
        duplicate.push(inventory[0].clone());
        assert!(
            retained_candidate_inventories([
                inventory.as_slice(),
                duplicate.as_slice(),
            ])
            .is_err()
        );

        let mut omission = inventory.clone();
        omission.pop();
        assert!(
            retained_candidate_inventories([
                inventory.as_slice(),
                omission.as_slice(),
            ])
            .is_err()
        );

        let mut drift = inventory.clone();
        drift[0].activation.runtime_generation += 1;
        drift[0].available = false;
        drift[0].reason = CandidateAvailabilityReason::MissingRuntime;
        assert!(
            retained_candidate_inventories([
                inventory.as_slice(),
                drift.as_slice(),
            ])
            .is_err()
        );
    }

    #[test]
    fn tagged_request_never_claims_lane_measurement() {
        let route = route();
        assert!(matches!(
            poll_placement(route.clone(), true),
            Poll::Ready(Err(_))
        ));
        assert_eq!(route.lock().unwrap().phase, RoutePhase::Unmeasured);
    }

    #[test]
    fn one_untagged_request_owns_measurement_and_peers_wait() {
        let route = route();
        let Poll::Ready(Ok(RouteExecution::Measure { environment, lease })) =
            poll_placement(route.clone(), false)
        else {
            panic!("first untagged request did not own measurement")
        };
        assert_eq!(route.lock().unwrap().phase, RoutePhase::Measuring);
        assert!(matches!(
            poll_placement(route.clone(), false),
            Poll::Pending
        ));
        assert!(matches!(poll_placement(route.clone(), true), Poll::Pending));
        let host = environment.host_identity;
        lease.commit(environment).unwrap();
        let Poll::Ready(Ok(RouteExecution::Optimal(environment))) =
            poll_placement(route.clone(), true)
        else {
            panic!("tagged waiter did not receive the measured environment")
        };
        assert_eq!(environment.host_identity, host);
        assert_eq!(route.lock().unwrap().phase, RoutePhase::Ready);
    }

    #[test]
    fn cancelled_measurement_is_terminal_and_routes_are_independent() {
        let failed = route();
        let healthy = route();
        let Poll::Ready(Ok(RouteExecution::Measure { lease, .. })) =
            poll_placement(failed.clone(), false)
        else {
            panic!("measurement lease was not issued")
        };
        assert_eq!(healthy.lock().unwrap().phase, RoutePhase::Unmeasured);
        drop(lease);
        assert_eq!(failed.lock().unwrap().phase, RoutePhase::Failed);
        assert!(matches!(poll_placement(failed, false), Poll::Ready(Err(_))));
        assert!(matches!(
            poll_placement(healthy, false),
            Poll::Ready(Ok(RouteExecution::Measure { .. }))
        ));
    }

    #[test]
    fn measurement_response_must_match_oracle_before_publication() {
        let exact = VerifiedResponse {
            bytes: 1,
            oracle: WorkOutputIdentity::u64(7),
            output: WorkOutputIdentity::u64(7),
            sha256: payload_hash(b"x"),
            status: 200,
        };
        assert!(require_measurement_response(Some(exact)).is_ok());
        let forged = VerifiedResponse {
            bytes: 1,
            oracle: WorkOutputIdentity::u64(7),
            output: WorkOutputIdentity::u64(8),
            sha256: payload_hash(b"x"),
            status: 200,
        };
        assert!(require_measurement_response(Some(forged)).is_err());
        assert!(require_measurement_response(None).is_err());
    }

    #[test]
    fn exact_response_body_owns_the_typed_receipt() {
        let body = b"body";
        let observation = ResponseObservation {
            body: body.to_vec(),
            status: 200,
        };
        let verified =
            verify_response(&request(&payload_hash(body)), observation)
                .unwrap()
                .unwrap();
        assert_eq!(verified.output, verified.oracle);

        let observation = ResponseObservation {
            body: body.to_vec(),
            status: 200,
        };
        let forged =
            verify_response(&request(&payload_hash(b"forged")), observation)
                .unwrap()
                .unwrap();
        assert_ne!(forged.output, forged.oracle);
    }

    #[test]
    fn response_parser_retains_exact_body_and_status() {
        let response = response_observation(
            b"HTTP/1.1 200\r\ncontent-length: 4\r\n\r\nbody",
        )
        .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"body");
        let response = response_observation(
            b"HTTP/1.1 200\r\nTransfer-Encoding: chunked\r\n\r\n\
              2\r\nbo\r\n2\r\ndy\r\n0\r\n\r\n",
        )
        .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"body");
        assert!(response_observation(b"HTTP/1.1 200\r\n").is_err());
        assert!(
            response_observation(
                b"HTTP/1.1 200\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody"
            )
            .is_err()
        );
        assert!(
            response_observation(
                b"HTTP/1.1 200\r\nTransfer-Encoding: chunked\r\n\
              Content-Length: 4\r\n\r\n4\r\nbody\r\n0\r\n\r\n"
            )
            .is_err()
        );
    }

    #[test]
    fn response_recorder_joins_sends_and_file_splice_on_one_socket() {
        let mut recorder = ResponseRecorder {
            destination: None,
            max_bytes: 64,
            sent: Vec::new(),
        };
        recorder.begin();
        recorder
            .record(7, b"HTTP/1.1 200\r\nContent-Length: 4\r\n\r\n", 1, 2)
            .unwrap();
        recorder.record(7, b"body", 1, 3).unwrap();
        assert!(recorder.record(8, b"forged", 1, 4).is_err());
        let response = recorder.take().unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"body");
    }
}
