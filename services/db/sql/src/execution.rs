use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::{
    cell::Cell, future::Future, net::SocketAddrV4, pin::Pin, time::Duration,
};

use polylogy_control::{
    Config, Launch, Runtime,
    cgroup::{self, Group},
    config::service_configuration_path,
    launch, ledger, process,
};
use polylogy_graph::{Body, Graph, Path as GraphPath, View};
use serde::{Deserialize, Serialize};
use wasm_direct_core::{
    builtins,
    fd::{AsRawFd, IntoRawFd, OwnedFd},
    fs::FileOptions,
    path::PathBuf,
    primitive::{Primitive, SignedPrimitive, U64Primitive},
};
use wasm_direct_tls::{Credentials, Halt, Request as TlsRequest};

pub use crate::consts::execution::{WORKER_PATH, WORKER_REQUEST_BYTES};
use crate::{
    Catalog, ResultSet, SqlError, SqlResult, Value,
    consts::execution::{CHUNK, GRAPH_EDGES, GRAPH_VERTICES},
    syntax::Query,
};

fn request_bytes() -> u64 {
    WORKER_REQUEST_BYTES.to_u64()
}
fn graph_bytes() -> u64 {
    32 * 1024 * 1024
}
fn deadline_ms() -> u32 {
    120_000
}
fn reserve_bytes() -> u64 {
    64 * 1024 * 1024
}
fn owned_paths() -> bool {
    true
}
fn runtime_program() -> String {
    "wasm-direct".into()
}
fn numa_program() -> String {
    "numactl".into()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub graph_path: String,
    /// An optional registered origin to verify against the local machine ID.
    #[serde(default)]
    pub local_machine: String,
    pub allowed_machines: Vec<String>,
    pub workers: Vec<Worker>,
    #[serde(default)]
    pub control: Config,
    #[serde(default = "runtime_program")]
    pub runtime: String,
    #[serde(default = "numa_program")]
    pub numactl: String,
    #[serde(default = "request_bytes")]
    pub request_bytes: u64,
    #[serde(default = "request_bytes")]
    pub response_bytes: u64,
    #[serde(default = "graph_bytes")]
    pub graph_bytes: u64,
    #[serde(default = "deadline_ms")]
    pub deadline_ms: u32,
    #[serde(default = "reserve_bytes")]
    pub runtime_reserve_bytes: u64,
    #[serde(default = "owned_paths")]
    pub require_owned_paths: bool,
    #[serde(default)]
    pub inbound_authorization: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Worker {
    pub id: String,
    pub machine: String,
    pub numa: String,
    pub memory: String,
    pub architecture: String,
    pub memory_limit_bytes: u64,
    #[serde(default)]
    pub priority: u32,
    pub transport: Transport,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Transport {
    Local {
        module: String,
    },
    Remote {
        address: String,
        authorization: String,
        ca_path: String,
        #[serde(default)]
        client_cert_path: Option<String>,
        #[serde(default)]
        client_key_path: Option<String>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerRequest {
    pub catalog: Catalog,
    pub query: Query,
    pub params: Vec<Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerResponse {
    pub result: Option<ResultSet>,
    pub error: Option<SqlError>,
}

impl WorkerResponse {
    pub fn from_result(result: SqlResult<ResultSet>) -> Self {
        match result {
            Ok(result) => Self {
                result: Some(result),
                error: None,
            },
            Err(error) => Self {
                result: None,
                error: Some(error),
            },
        }
    }

    pub fn into_result(self) -> SqlResult<ResultSet> {
        match (self.result, self.error) {
            (Some(result), None) => Ok(result),
            (None, Some(error)) => Err(error),
            _ => Err(SqlError::new(
                "08P01",
                "Worker response requires exactly one result or error",
            )),
        }
    }
}

#[derive(Serialize)]
struct RequestRef<'a> {
    catalog: &'a Catalog,
    query: &'a Query,
    params: &'a [Value],
}

struct Placement<'a> {
    worker: &'a Worker,
    cpus: String,
    memory_node: u32,
    route: GraphPath,
    memory_route: GraphPath,
}

fn io_error(error: impl core::fmt::Display) -> SqlError {
    SqlError::new("58030", format!("Guest execution I/O: {error}"))
}

fn configuration(message: impl Into<String>) -> SqlError {
    SqlError::new("22023", message)
}

fn allowance(value: u64, maximum: usize, name: &str) -> SqlResult<usize> {
    let value = usize::try_from(value).map_err(|_| {
        configuration(format!("{name} exceeds address capacity"))
    })?;
    if value == 0 || value > maximum {
        return Err(configuration(format!(
            "{name} requires 1 through {maximum} bytes"
        )));
    }
    Ok(value)
}

impl Settings {
    /// Reads distributed execution settings from the service or account.
    pub async fn load() -> SqlResult<Option<Self>> {
        let path = service_configuration_path(
            "CDL_DB_EXECUTION_CONFIG",
            "connected-data-lake",
            "db-execution.json",
        )
        .await
        .map_err(io_error)?;
        let Some(path) = path else {
            return Ok(None);
        };
        let settings = PathBuf::try_from(path.as_str()).map_err(io_error)?;
        match builtins::fs::statx(&settings).await {
            Ok(_) => {
                let bytes = read_file(&path, 1024 * 1024).await?;
                serde_json::from_slice(&bytes).map(Some).map_err(|e| {
                    configuration(format!("Execution settings: {e}"))
                })
            }
            Err(e)
                if *e.kind()
                    == wasm_direct_core::error::ErrorKind::NotFound =>
            {
                Ok(None)
            }
            Err(e) => Err(io_error(e)),
        }
    }

    pub fn accepts_authorization(&self, supplied: &str) -> bool {
        if self.inbound_authorization.len() < 24 {
            return false;
        }
        let expected = self.inbound_authorization.as_bytes();
        let supplied = supplied.as_bytes();
        let mut difference = expected.len() ^ supplied.len();
        for (i, value) in expected.iter().enumerate() {
            difference |=
                usize::from(*value ^ supplied.get(i).copied().unwrap_or(0));
        }
        difference == 0
    }
}

async fn read_file(name: &str, limit: usize) -> SqlResult<Vec<u8>> {
    let path = PathBuf::try_from(name).map_err(io_error)?;
    let fd = builtins::fs::open_file(&path, FileOptions::default().read_only())
        .await
        .map_err(io_error)?;
    let mut bytes = Vec::new();
    let answer = loop {
        let count =
            CHUNK.min(limit.saturating_sub(bytes.len()).saturating_add(1));
        match builtins::pipe::pread(
            fd.as_raw_fd(),
            bytes.len().to_i64(),
            &mut bytes,
            count.to_u64(),
            false,
        )
        .await
        {
            Ok(0) => break Ok(()),
            Ok(_) if bytes.len() > limit => {
                break Err(SqlError::new(
                    "54000",
                    "Execution file exceeds its byte allowance",
                ));
            }
            Ok(_) => {}
            Err(e) => break Err(io_error(e)),
        }
    };
    let closed = builtins::pipe::close(fd.into_raw_fd())
        .await
        .map_err(io_error);
    answer?;
    closed?;
    Ok(bytes)
}

async fn write_file(name: &str, bytes: &[u8]) -> SqlResult<()> {
    let path = PathBuf::try_from(name).map_err(io_error)?;
    let fd = builtins::fs::open_file(
        &path,
        FileOptions::default().write_only().create(),
    )
    .await
    .map_err(io_error)?;
    let mut offset = 0usize;
    let answer = loop {
        if offset == bytes.len() {
            break Ok(());
        }
        let count = CHUNK.min(bytes.len() - offset);
        match builtins::pipe::pwrite(
            &bytes[offset..offset + count],
            fd.as_raw_fd(),
            offset.to_i64(),
            count.to_u64(),
            false,
        )
        .await
        {
            Ok(0) => {
                break Err(SqlError::new(
                    "58030",
                    "Execution request requires writable storage",
                ));
            }
            Ok(n) if n <= count.to_u64() => offset += n.to_usize_or_max(),
            Ok(_) => {
                break Err(SqlError::new(
                    "58030",
                    "Execution write exceeds its buffer",
                ));
            }
            Err(e) => break Err(io_error(e)),
        }
    };
    let closed = builtins::pipe::close(fd.into_raw_fd())
        .await
        .map_err(io_error);
    answer?;
    closed
}

async fn mkdir(name: &str, recursive: bool) -> SqlResult<()> {
    let path = PathBuf::try_from(name).map_err(io_error)?;
    builtins::fs::mkdir(&path, 0o700, recursive)
        .await
        .map_err(io_error)
}

async fn unlink(name: &str) -> SqlResult<()> {
    let path = PathBuf::try_from(name).map_err(io_error)?;
    match builtins::fs::unlink(&path).await {
        Ok(()) => Ok(()),
        Err(e) if *e.kind() == wasm_direct_core::error::ErrorKind::NotFound => {
            Ok(())
        }
        Err(e) => Err(io_error(e)),
    }
}

async fn rmdir(name: &str) -> SqlResult<()> {
    let path = PathBuf::try_from(name).map_err(io_error)?;
    match builtins::fs::rmdir(&path).await {
        Ok(()) => Ok(()),
        Err(e) if *e.kind() == wasm_direct_core::error::ErrorKind::NotFound => {
            Ok(())
        }
        Err(e) => Err(io_error(e)),
    }
}

pub async fn read_worker_request() -> SqlResult<WorkerRequest> {
    let mut bytes = Vec::new();
    loop {
        let count = CHUNK.min(
            WORKER_REQUEST_BYTES
                .saturating_sub(bytes.len())
                .saturating_add(1),
        );
        let read = builtins::pipe::read(0, &mut bytes, count.to_u64(), false)
            .await
            .map_err(io_error)?;
        if bytes.len() > WORKER_REQUEST_BYTES {
            return Err(SqlError::new(
                "54000",
                "Worker request exceeds its byte allowance",
            ));
        }
        if read == 0 {
            break;
        }
    }
    if bytes.is_empty() {
        bytes = read_file("request.json", WORKER_REQUEST_BYTES).await?;
    }
    serde_json::from_slice(&bytes)
        .map_err(|e| SqlError::new("08P01", format!("Worker request: {e}")))
}

async fn topology(settings: &Settings) -> SqlResult<Graph> {
    let limit =
        allowance(settings.graph_bytes, 64 * 1024 * 1024, "Graph allowance")?;
    let graph: Graph =
        serde_json::from_slice(&read_file(&settings.graph_path, limit).await?)
            .map_err(|e| configuration(format!("Polylogy graph: {e}")))?;
    if graph.vertices.len() > GRAPH_VERTICES || graph.edges.len() > GRAPH_EDGES
    {
        return Err(SqlError::new(
            "54000",
            "Polylogy graph exceeds execution topology capacity",
        ));
    }
    let mut ids = BTreeSet::new();
    for vertex in &graph.vertices {
        if !ids.insert(vertex.id.as_str()) {
            return Err(configuration(
                "Polylogy vertices require distinct identifiers",
            ));
        }
    }
    if graph.edges.iter().any(|edge| {
        !ids.contains(edge.from.as_str()) || !ids.contains(edge.to.as_str())
    }) {
        return Err(configuration(
            "Polylogy edges require registered endpoint vertices",
        ));
    }
    Ok(graph)
}

fn token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

fn path_allowed(
    path: &GraphPath,
    view: &View<'_>,
    settings: &Settings,
) -> bool {
    (!settings.require_owned_paths || path.solid())
        && path.hops.iter().all(|hop| {
            view.vertex(&hop.to).is_some_and(|vertex| {
                !matches!(vertex.body, Body::Machine(_))
                    || settings.allowed_machines.contains(&vertex.id)
            })
        })
}

fn cpu_list(list: &str) -> bool {
    if list.is_empty() || list.len() > 8192 {
        return false;
    }
    list.split(',').all(|part| {
        let mut range = part.split('-');
        let first = range.next().and_then(|n| n.parse::<u32>().ok());
        let second = range.next();
        match (first, second, range.next()) {
            (Some(_), None, None) => true,
            (Some(a), Some(b), None) => b.parse::<u32>().is_ok_and(|b| a <= b),
            _ => false,
        }
    })
}

fn remote_address(address: &str) -> SqlResult<SocketAddrV4> {
    let authority = address
        .strip_prefix("https://")
        .ok_or_else(|| configuration("Remote workers require HTTPS"))?;
    let address = authority.parse::<SocketAddrV4>().map_err(|_| {
        configuration(
            "Remote HTTPS authority requires a private IPv4 address and port",
        )
    })?;
    if !address.ip().is_private() || address.port() == 0 {
        return Err(SqlError::new(
            "42501",
            "Remote workers require a private network address and a positive port",
        ));
    }
    Ok(address)
}

fn placements<'a>(
    graph: &Graph,
    settings: &'a Settings,
    local_machine: &str,
    payload_bytes: usize,
    local_only: Option<&str>,
) -> SqlResult<Vec<Placement<'a>>> {
    if settings.workers.is_empty() || settings.workers.len() > 256 {
        return Err(configuration(
            "Worker registration requires 1 through 256 entries",
        ));
    }
    if settings.deadline_ms == 0 || settings.deadline_ms > 3_600_000 {
        return Err(configuration(
            "Execution deadline requires 1 through 3600000 milliseconds",
        ));
    }
    if !settings
        .allowed_machines
        .iter()
        .any(|id| id == local_machine)
    {
        return Err(SqlError::new(
            "42501",
            "Execution origin requires an allowed machine",
        ));
    }
    let view = View::new(graph);
    let origin = view.vertex(local_machine).ok_or_else(|| {
        configuration("Execution origin requires a Polylogy machine")
    })?;
    if !matches!(origin.body, Body::Machine(_)) {
        return Err(configuration(
            "Execution origin requires a machine vertex",
        ));
    }
    if !origin.realm.is_owned() {
        return Err(SqlError::new(
            "42501",
            "Execution origin requires Polylogy ownership",
        ));
    }
    let working_bytes = payload_bytes
        .to_u64()
        .checked_mul(4)
        .and_then(|n| n.checked_add(settings.runtime_reserve_bytes))
        .ok_or_else(|| {
            SqlError::new("54000", "Snapshot exceeds execution capacity")
        })?;
    let mut seen = BTreeSet::new();
    let mut memory_totals = BTreeMap::<&str, u64>::new();
    let mut candidates = Vec::new();
    for worker in &settings.workers {
        if !token(&worker.id) || !seen.insert(worker.id.as_str()) {
            return Err(configuration(
                "Workers require distinct alphanumeric identifiers",
            ));
        }
        if !settings.allowed_machines.contains(&worker.machine) {
            continue;
        }
        let machine = view.vertex(&worker.machine).ok_or_else(|| {
            configuration(format!(
                "Worker {} requires its registered machine",
                worker.id
            ))
        })?;
        let Body::Machine(machine_body) = &machine.body else {
            return Err(configuration(
                "Worker machine requires a machine vertex",
            ));
        };
        if machine_body.arch != worker.architecture
            || worker.architecture.is_empty()
        {
            return Err(configuration(format!(
                "Worker {} architecture differs from its machine",
                worker.id
            )));
        }
        if machine_body.ready == Some(false)
            || machine.availability.as_ref().is_some_and(|a| !a.is_free())
        {
            continue;
        }
        let numa = view
            .vertex(&worker.numa)
            .ok_or_else(|| configuration("Worker requires its NUMA vertex"))?;
        let Body::Numa(numa_body) = &numa.body else {
            return Err(configuration(
                "Worker CPU placement requires a NUMA vertex",
            ));
        };
        let memory = view.vertex(&worker.memory).ok_or_else(|| {
            configuration("Worker requires its memory vertex")
        })?;
        let Body::Memory(memory_body) = &memory.body else {
            return Err(configuration(
                "Worker memory placement requires a memory vertex",
            ));
        };
        if !view
            .ancestors(&worker.numa)
            .contains(&worker.machine.as_str())
            || !view
                .ancestors(&worker.memory)
                .contains(&worker.machine.as_str())
        {
            return Err(configuration(
                "Worker CPU and memory vertices must belong to its machine",
            ));
        }
        if !cpu_list(&numa_body.cpus) {
            return Err(configuration(
                "Worker NUMA CPU list requires numeric ranges",
            ));
        }
        let total = memory_totals.entry(worker.memory.as_str()).or_default();
        *total =
            total
                .checked_add(worker.memory_limit_bytes)
                .ok_or_else(|| {
                    configuration(
                        "Worker memory reservations exceed integer capacity",
                    )
                })?;
        if worker.memory_limit_bytes == 0 || *total > memory_body.bytes {
            return Err(configuration(
                "Registered worker memory reservations exceed their Polylogy memory tier",
            ));
        }
        if worker.memory_limit_bytes < working_bytes {
            continue;
        }
        if numa.availability.as_ref().is_some_and(|a| !a.is_free())
            || memory.availability.as_ref().is_some_and(|a| !a.is_free())
        {
            continue;
        }
        match &worker.transport {
            Transport::Local { module } => {
                if worker.machine != local_machine {
                    return Err(configuration(
                        "Local transport requires the execution origin machine",
                    ));
                }
                if !module.starts_with('/') || module.as_bytes().contains(&0) {
                    return Err(configuration(
                        "Local guest module requires an absolute registered path",
                    ));
                }
            }
            Transport::Remote {
                address,
                authorization,
                ca_path,
                client_cert_path,
                client_key_path,
            } => {
                if worker.machine == local_machine {
                    return Err(configuration(
                        "Origin-machine workers use local transport",
                    ));
                }
                let address = remote_address(address)?;
                if !machine.answers(&address.ip().to_string()) {
                    return Err(configuration(
                        "Remote endpoint address requires its Polylogy machine identity",
                    ));
                }
                if !ca_path.starts_with('/')
                    || client_cert_path.is_some() != client_key_path.is_some()
                    || client_cert_path
                        .as_ref()
                        .is_some_and(|p| !p.starts_with('/'))
                    || client_key_path
                        .as_ref()
                        .is_some_and(|p| !p.starts_with('/'))
                {
                    return Err(configuration(
                        "Remote worker requires its registered CA path and a paired optional client identity",
                    ));
                }
                if authorization.len() < 24
                    || authorization.len() > 4096
                    || authorization.bytes().any(|b| b < b' ' || b == 127)
                {
                    return Err(configuration(
                        "Remote worker authorization requires 24 through 4096 printable bytes",
                    ));
                }
            }
        }
        if local_only.is_some_and(|id| {
            id != worker.id
                || !matches!(worker.transport, Transport::Local { .. })
        }) {
            continue;
        }
        let Some(route) = view.path(local_machine, &worker.machine) else {
            continue;
        };
        let Some(memory_route) = view.path(&worker.numa, &worker.memory) else {
            continue;
        };
        if !path_allowed(&route, &view, settings)
            || !path_allowed(&memory_route, &view, settings)
        {
            continue;
        }
        if matches!(worker.transport, Transport::Remote { .. })
            && !route.solid()
        {
            continue;
        }
        candidates.push(Placement {
            worker,
            cpus: numa_body.cpus.clone(),
            memory_node: memory_body.node,
            route,
            memory_route,
        });
    }
    candidates.sort_by_key(|p| {
        (
            p.worker.priority,
            p.route.dotted(),
            p.route
                .hops
                .iter()
                .filter_map(|h| h.rtt_us)
                .fold(0u64, u64::saturating_add),
            p.route.hops.len(),
            p.memory_route.hops.len(),
            p.worker.id.clone(),
        )
    });
    if candidates.is_empty() {
        return Err(SqlError::new(
            "53000",
            "Query requires an allowed available worker with sufficient registered memory and an accepted topology path",
        ));
    }
    Ok(candidates)
}

fn encode_request(
    catalog: &Catalog,
    query: &Query,
    params: &[Value],
    settings: &Settings,
) -> SqlResult<Vec<u8>> {
    let limit = allowance(
        settings.request_bytes,
        WORKER_REQUEST_BYTES,
        "Request allowance",
    )?;
    let bytes = serde_json::to_vec(&RequestRef {
        catalog,
        query,
        params,
    })
    .map_err(io_error)?;
    if bytes.len() > limit {
        return Err(SqlError::new(
            "54000",
            "Catalog snapshot and query exceed the worker request allowance",
        ));
    }
    Ok(bytes)
}

pub async fn run(
    catalog: &Catalog,
    query: &Query,
    params: &[Value],
    settings: &Settings,
) -> SqlResult<ResultSet> {
    let bytes = encode_request(catalog, query, params, settings)?;
    let graph = topology(settings).await?;
    let origin = local_identity(&graph, settings).await?;
    let candidates = placements(&graph, settings, origin, bytes.len(), None)?;
    let selected = &candidates[0];
    match &selected.worker.transport {
        Transport::Local { module } => {
            local(selected, module, &bytes, settings).await
        }
        Transport::Remote { .. } => {
            remote(selected.worker, &bytes, settings).await
        }
    }
}

pub async fn accept(
    request: &WorkerRequest,
    worker_id: &str,
    settings: &Settings,
) -> SqlResult<ResultSet> {
    if !token(worker_id) {
        return Err(configuration(
            "Worker selection requires its registered identifier",
        ));
    }
    let bytes = encode_request(
        &request.catalog,
        &request.query,
        &request.params,
        settings,
    )?;
    let graph = topology(settings).await?;
    let origin = local_identity(&graph, settings).await?;
    let candidates =
        placements(&graph, settings, origin, bytes.len(), Some(worker_id))?;
    let selected = &candidates[0];
    let Transport::Local { module } = &selected.worker.transport else {
        return Err(configuration("Worker intake requires local transport"));
    };
    local(selected, module, &bytes, settings).await
}

pub async fn write_worker_response(response: &WorkerResponse) -> SqlResult<()> {
    let mut bytes = serde_json::to_vec(response).map_err(io_error)?;
    if bytes.len() > WORKER_REQUEST_BYTES {
        return Err(SqlError::new(
            "54000",
            "Worker result exceeds its byte allowance",
        ));
    }
    bytes.push(b'\n');
    let mut remaining = bytes.as_slice();
    while !remaining.is_empty() {
        let written = builtins::pipe::write(
            remaining,
            1,
            remaining.len().to_u64(),
            false,
        )
        .await
        .map_err(io_error)?;
        if written == 0 || written > remaining.len().to_u64() {
            return Err(SqlError::new(
                "58030",
                "Worker response requires a writable output pipe",
            ));
        }
        remaining = &remaining[written.to_usize_or_max()..];
    }
    Ok(())
}

async fn worker_lock(control: &Config, worker: &Worker) -> SqlResult<OwnedFd> {
    let directory = control.state_path("db-worker-locks");
    mkdir(&directory, true).await?;
    let path = PathBuf::try_from(format!("{directory}/{}.lock", worker.id))
        .map_err(io_error)?;
    let fd = builtins::fs::open_file(
        &path,
        FileOptions::default().read_write().create(),
    )
    .await
    .map_err(io_error)?;
    match builtins::fs::flock(fd.as_raw_fd(), 2 | 4).await {
        Ok(()) => Ok(fd),
        Err(error) => {
            if let Err(error) = builtins::pipe::close(fd.into_raw_fd()).await {
                ::wasm_direct_core::tracing::warn!(
                    "failed to close a descriptor: {error}"
                );
            }
            if matches!(
                *error.kind(),
                wasm_direct_core::error::ErrorKind::ResourceBusy
                    | wasm_direct_core::error::ErrorKind::WouldBlock
            ) {
                Err(SqlError::new(
                    "53300",
                    format!("Worker {} serves another query", worker.id),
                ))
            } else {
                Err(io_error(error))
            }
        }
    }
}

async fn local_identity<'a>(
    graph: &'a Graph,
    settings: &Settings,
) -> SqlResult<&'a str> {
    let observed = ledger::machine_id().await.map_err(io_error)?;
    if settings.local_machine.is_empty() {
        let mut matches = graph.vertices.iter().filter(|vertex| {
            vertex.realm.is_owned()
                && settings.allowed_machines.contains(&vertex.id)
                && matches!(&vertex.body, Body::Machine(machine) if machine.machine_id == observed)
        });
        let origin = matches.next().ok_or_else(|| {
            SqlError::new(
                "42501",
                "Local machine has no allowed Polylogy registration",
            )
        })?;
        if matches.next().is_some() {
            return Err(configuration(
                "Local machine has multiple allowed Polylogy registrations",
            ));
        }
        return Ok(&origin.id);
    }

    let view = View::new(graph);
    let vertex = view.vertex(&settings.local_machine).ok_or_else(|| {
        configuration("Local worker requires its machine vertex")
    })?;
    let Body::Machine(machine) = &vertex.body else {
        return Err(configuration("Local worker requires a machine identity"));
    };
    if observed != machine.machine_id {
        return Err(SqlError::new(
            "42501",
            "Local machine identity differs from its registered Polylogy machine",
        ));
    }
    Ok(&vertex.id)
}

async fn clean_directory(
    directory: &str,
    stdout: Option<&str>,
    stderr: Option<&str>,
) -> SqlResult<()> {
    let mut first = None;
    for path in [
        Some(format!("{directory}/request.json")),
        stdout.map(ToString::to_string),
        stderr.map(ToString::to_string),
    ]
    .into_iter()
    .flatten()
    {
        if let Err(error) = unlink(&path).await {
            first.get_or_insert(error);
        }
    }
    for path in [format!("{directory}/proc"), directory.to_string()] {
        if let Err(error) = rmdir(&path).await {
            first.get_or_insert(error);
        }
    }
    match first {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

async fn local(
    placement: &Placement<'_>,
    module: &str,
    bytes: &[u8],
    settings: &Settings,
) -> SqlResult<ResultSet> {
    let mut control = settings.control.clone();
    control.resolve_host_defaults().await.map_err(io_error)?;
    let lock = worker_lock(&control, placement.worker).await?;
    let answer =
        local_locked(placement, module, bytes, settings, control).await;
    let closed = builtins::pipe::close(lock.into_raw_fd())
        .await
        .map_err(io_error);
    let result = answer?;
    closed?;
    Ok(result)
}

async fn local_locked(
    placement: &Placement<'_>,
    module: &str,
    bytes: &[u8],
    settings: &Settings,
    mut control: Config,
) -> SqlResult<ResultSet> {
    let response_limit = allowance(
        settings.response_bytes,
        WORKER_REQUEST_BYTES,
        "Response allowance",
    )?;
    let runtime = process::resolve(&control, &settings.runtime)
        .await
        .map_err(io_error)?;
    let numa = process::resolve(&control, &settings.numactl)
        .await
        .map_err(io_error)?;
    let tag = process::random()
        .await
        .map_err(io_error)?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let name = format!("db-{tag}");
    let parent = control.state_path("db-workers");
    mkdir(&parent, true).await?;
    let directory = format!("{parent}/{name}");
    mkdir(&directory, false).await?;
    if let Err(error) =
        write_file(&format!("{directory}/request.json"), bytes).await
    {
        if let Err(error) = clean_directory(&directory, None, None).await {
            ::wasm_direct_core::tracing::warn!(
                "failed to clean a work directory: {error}"
            );
        }
        return Err(error);
    }
    control.state = directory.clone();
    let mut group = Group::named(&control, &name);
    group.cpus = Some(placement.cpus.clone());
    group.mems = Some(placement.memory_node.to_string());
    group.memory_max = Some(placement.worker.memory_limit_bytes);
    group.pids_max = Some(256);
    let guest_bytes = placement
        .worker
        .memory_limit_bytes
        .saturating_sub(settings.runtime_reserve_bytes)
        / 65_536
        * 65_536;
    if guest_bytes < 65_536 {
        if let Err(error) = clean_directory(&directory, None, None).await {
            ::wasm_direct_core::tracing::warn!(
                "failed to clean a work directory: {error}"
            );
        }
        return Err(SqlError::new(
            "53000",
            "Worker memory requires runtime reserve and at least one guest page",
        ));
    }
    let launch = Launch {
        name,
        runtime: Runtime::Native {
            program: numa,
            args: vec![
                format!("--physcpubind={}", placement.cpus),
                format!("--membind={}", placement.memory_node),
                runtime,
                "run".into(),
                "--namespace".into(),
                "db".into(),
                "--name".into(),
                "query-worker".into(),
                "--wasmtime-memory-size".into(),
                format!("{guest_bytes}B"),
                module.to_string(),
            ],
        },
        env: BTreeMap::new(),
        group: group.clone(),
        cwd: Some(directory.clone()),
    };
    let started = match launch::start(&control, &launch).await {
        Ok(started) => started,
        Err(error) => {
            if let Err(error) = cgroup::remove(&control, &group).await {
                ::wasm_direct_core::tracing::warn!(
                    "failed to remove a control group: {error}"
                );
            }
            if let Err(error) = clean_directory(&directory, None, None).await {
                ::wasm_direct_core::tracing::warn!(
                    "failed to clean a work directory: {error}"
                );
            }
            return Err(io_error(error));
        }
    };
    let outcome = async {
        let code = process::wait(
            &control,
            started.spawned.handle,
            Duration::from_millis(u64::from(settings.deadline_ms)),
        )
        .await
        .map_err(io_error)?;
        let code = code.ok_or_else(|| {
            SqlError::new("57014", "Worker execution reached its deadline")
        })?;
        if code != 0 {
            let stderr = read_file(&started.spawned.stderr, 4096)
                .await
                .unwrap_or_default();
            return Err(SqlError::new(
                "58000",
                format!(
                    "Worker {} exited with status {code}: {}",
                    placement.worker.id,
                    String::from_utf8_lossy(&stderr)
                ),
            ));
        }
        let body = read_file(&started.spawned.stdout, response_limit).await?;
        let response: WorkerResponse =
            serde_json::from_slice(&body).map_err(|e| {
                SqlError::new("08P01", format!("Local worker response: {e}"))
            })?;
        response.into_result()
    }
    .await;
    let stopped = launch::stop(&control, &started.group)
        .await
        .map_err(io_error);
    if let Err(error) =
        builtins::process::terminate(started.spawned.handle).await
    {
        ::wasm_direct_core::tracing::warn!(
            "failed to terminate a process: {error}"
        );
    }
    if let Err(error) = builtins::process::release(started.spawned.handle).await
    {
        ::wasm_direct_core::tracing::warn!(
            "failed to release a process: {error}"
        );
    }
    let cleaned = clean_directory(
        &directory,
        Some(&started.spawned.stdout),
        Some(&started.spawned.stderr),
    )
    .await;
    let result = outcome?;
    stopped?;
    cleaned?;
    Ok(result)
}

struct Deadline {
    end_ms: i64,
    ended: Cell<bool>,
}

impl Halt for Deadline {
    fn halted(&self) -> bool {
        self.ended.get()
    }

    fn halting(&self) -> Pin<Box<dyn Future<Output = ()> + '_>> {
        Box::pin(async move {
            let now = match builtins::clock::wall_clock_now().await {
                Ok(now) => now.as_millisecond(),
                Err(_) => {
                    self.ended.set(true);
                    return;
                }
            };
            let remaining = self.end_ms.saturating_sub(now);
            if remaining > 0 {
                if let Err(error) = builtins::time::sleep(
                    Duration::from_millis(remaining.to_unsigned()),
                )
                .await
                {
                    ::wasm_direct_core::tracing::warn!(
                        "failed to sleep until the deadline: {error}"
                    );
                }
            }
            self.ended.set(true);
        })
    }
}

async fn remote(
    worker: &Worker,
    bytes: &[u8],
    settings: &Settings,
) -> SqlResult<ResultSet> {
    let Transport::Remote {
        address,
        authorization,
        ca_path,
        client_cert_path,
        client_key_path,
    } = &worker.transport
    else {
        return Err(configuration("Remote execution requires an HTTPS worker"));
    };
    remote_address(address)?;
    let limit = allowance(
        settings.response_bytes,
        WORKER_REQUEST_BYTES,
        "Response allowance",
    )?;
    let ca = read_file(ca_path, 1024 * 1024).await?;
    if ca.is_empty() {
        return Err(configuration(
            "Remote worker requires its configured certificate authorities",
        ));
    }
    let certificate = match client_cert_path {
        Some(path) => read_file(path, 256 * 1024).await?,
        None => Vec::new(),
    };
    let key = match client_key_path {
        Some(path) => read_file(path, 32 * 1024).await?,
        None => Vec::new(),
    };
    let credentials = Credentials {
        ca_pem: &ca,
        client_cert_pem: &certificate,
        client_key_pem: &key,
    };
    let url = format!("{address}{WORKER_PATH}");
    let headers = [
        ("content-type", "application/json"),
        ("authorization", authorization.as_str()),
        ("x-cdl-worker", worker.id.as_str()),
    ];
    let request = TlsRequest {
        method: "POST",
        url: &url,
        headers: &headers,
        body: bytes,
    };
    let now = builtins::clock::wall_clock_now()
        .await
        .map_err(io_error)?
        .as_millisecond();
    let deadline = Deadline {
        end_ms: now.saturating_add(i64::from(settings.deadline_ms)),
        ended: Cell::new(false),
    };
    let response = request
        .halting_bounded_with_credentials(&credentials, &deadline, limit)
        .await
        .map_err(io_error)?
        .ok_or_else(|| {
            SqlError::new(
                "57014",
                "Remote worker execution reached its deadline",
            )
        })?;
    if response.body.is_empty() || response.body.len() > limit {
        return Err(SqlError::new(
            "54000",
            "Remote worker requires a JSON response within its byte allowance",
        ));
    }
    let answer = serde_json::from_slice::<WorkerResponse>(&response.body)
        .map_err(|e| {
            SqlError::new("08P01", format!("Remote worker response: {e}"))
        })?;
    if !(200..300).contains(&response.status) {
        return match answer.error {
            Some(error) => Err(error),
            None => Err(SqlError::new(
                "08006",
                format!(
                    "Remote worker returned HTTP status {}",
                    response.status
                ),
            )),
        };
    }
    answer.into_result()
}
