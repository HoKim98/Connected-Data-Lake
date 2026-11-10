//! Searches generated logs where a CNV1 backend holds them and serves the
//! matching records to a browser.

use std::{
    fs,
    io::{self, Read},
    net::{Shutdown, TcpListener, TcpStream},
    os::{fd::AsRawFd, unix::net::UnixStream},
    path::{Path, PathBuf},
    time::Instant,
};

use clap::Parser;
use wasm_direct_core::{
    RuntimeBuilder,
    dylib::{
        handle::{GuestWorkHandleExt, TypedGuestWork},
        wasmtime::WasmtimeEngineBuilder,
    },
    primitive::{ShortPrimitive, U64Primitive},
};
use wasm_direct_example_web::{
    Client, Method, Request,
    demo::NvmeDemo,
    json::{Value, json},
    respond,
    workspace::Workspace,
};
use wasm_direct_example_web_converged_nvme_websocket::{
    Namespace,
    protocol::{self, *},
};

/// Command-line arguments of the log search demo.
#[derive(Parser)]
struct Args {
    /// CNV1 backend executable; the example backend stands in when it is
    /// absent.
    #[arg(env = "EXAMPLE_CNV1_RUNNER")]
    runner: Option<PathBuf>,
    /// Wasm guest module of the backend.
    #[arg(env = "EXAMPLE_CNV1_MODULE")]
    module: Option<PathBuf>,
    /// New directory receiving the image and the results.
    #[arg(env = "EXAMPLE_CASE_OUTPUT")]
    output: Option<PathBuf>,
    /// Existing operating log copied into the dedicated CNV1 namespace.
    #[arg(long, env = "EXAMPLE_CASE_OPERATIONS_LOG")]
    operations_log: Option<PathBuf>,
    /// Bytes consumed by each step of the guest line filter.
    #[arg(long, default_value_t = 65536, value_parser = clap::value_parser!(u32).range(1..=1048576))]
    filter_chunk_bytes: u32,
    /// WebAssembly module executing the ERROR filter.
    #[arg(long, env = "EXAMPLE_CASE_FILTER_MODULE")]
    filter_module: Option<PathBuf>,
    /// File receiving the browser endpoint once the page serves.
    #[arg(long, env = "EXAMPLE_CASE_ANNOUNCE")]
    announce: Option<PathBuf>,
    /// Cargo executable that builds the backend and its guest.
    #[arg(long, env = "CARGO", default_value = "cargo")]
    cargo: PathBuf,
    /// Cargo target directory; a relative path starts at the repository
    /// root.
    #[arg(long, env = "CARGO_TARGET_DIR", default_value = "target")]
    target_dir: PathBuf,
    /// Root of the generated example inputs; `examples` inside the target
    /// directory stands in when it is absent.
    #[arg(long, env = "EXAMPLE_DATA_ROOT")]
    data_root: Option<PathBuf>,

    /// eDMA and event output of the WebAssembly filter runtime.
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
    /// Engine configuration used for each query's WebAssembly module.
    #[command(flatten)]
    filter_engine: WasmtimeEngineBuilder,
}

/// One immutable log the backend holds.
struct Dataset {
    /// Catalog record the browser reads.
    metadata: Value,
    /// Identifier the browser selects the log by.
    id: &'static str,
    /// Bytes of the log.
    bytes: usize,
    /// First logical block of the log.
    lba: u64,
    /// Blocks the log spans.
    blocks: u32,
}

/// Owns the descriptor lent to the filter's single CNV1 reader.
struct InputConnection {
    client: Client,
    nsid: u32,
    next_id: u32,
}

/// Generates the payments operating log.
fn operations_log() -> Vec<u8> {
    let mut text =
        "x".repeat(65534) + "ERROR split over the 64KiB read boundary\r\n";
    for i in 0..90000 {
        let severity = if i % 97 == 0 {
            "ERROR"
        } else if i % 31 == 0 {
            "WARN"
        } else {
            "INFO"
        };
        let row =
            format!("row={i:06} service=payments {severity} request={i} ");
        text.push_str(&row);
        text.push_str(&"x".repeat(127 - row.len()));
        text.push('\n');
    }
    text.push_str("long-record ");
    text.push_str(&"x".repeat(200000));
    text.push_str(" ERROR UTF-8 장애\nINFO error in lowercase stays outside the search\n\nERROR final record closed by the end of the file");
    text.into_bytes()
}

/// Writes both logs through CNV1 and flushes them.
fn prepare(
    ns: &mut Namespace,
    directory: &Path,
    operating_log: Option<&Path>,
) -> io::Result<Vec<Dataset>> {
    let mut datasets = vec![];
    let mut lba = 0;
    let (operations_name, operations) = match operating_log {
        Some(path) => ("Payments operating log (provided)", fs::read(path)?),
        None => ("Payments operating log (generated)", operations_log()),
    };
    for (id, name, data) in [
        ("operations", operations_name, operations),
        (
            "healthy",
            "Healthy log (generated)",
            b"INFO healthy\nWARN retry\n".to_vec(),
        ),
    ] {
        fs::write(directory.join(format!("{id}.log")), &data)?;
        let mut padded = data.clone();
        padded.resize(data.len().div_ceil(4096) * 4096, 0);
        let blocks =
            u32::try_from(padded.len() / 4096).map_err(io::Error::other)?;
        for (index, chunk) in padded.chunks(MAX_DATA).enumerate() {
            ns.exchange(
                WRITE,
                lba + (index * MAX_DATA / 4096).to_u64(),
                u32::try_from(chunk.len() / 4096).map_err(io::Error::other)?,
                chunk,
            )?;
        }
        datasets.push(Dataset {
            metadata: json!({"id":id,"name":name,"bytes":data.len(),"ready":true,"operation":"literal-ERROR-records","storage":"dedicated-file-via-Rust-Wasm-CNV1"}),
            id,
            bytes: data.len(),
            lba,
            blocks,
        });
        lba += u64::from(blocks);
    }
    ns.exchange(FLUSH, 0, 0, &[])?;
    Ok(datasets)
}

/// Reads the original download through the connection between guest calls.
fn read(source: &mut InputConnection, d: &Dataset) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    for block in (0..d.blocks).step_by(16) {
        let next_id = source.next_id.checked_add(1).ok_or_else(|| {
            io::Error::other("CNV1 request ID range exhausted")
        })?;
        let request = protocol::Request {
            op: READ,
            id: source.next_id,
            nsid: source.nsid,
            lba: d.lba + u64::from(block),
            blocks: (d.blocks - block).min(16),
            len: 0,
        };
        let mut expected = request.response(OK, &[]);
        let reply = source.client.exchange(&expected)?;
        let payload_bytes = request.blocks * 4096;
        expected[28..32].copy_from_slice(&payload_bytes.to_le_bytes());
        if reply.len() != HEADER + payload_bytes.to_usize()
            || reply[..HEADER] != expected
        {
            return Err(io::Error::other("CNV1 input differs from its range"));
        }
        bytes.extend_from_slice(&reply[HEADER..]);
        source.next_id = next_id;
    }
    bytes.truncate(d.bytes);
    Ok(bytes)
}

/// Writes `value` as a JSON response of `status`.
fn send_json(s: &mut TcpStream, status: u16, value: Value) -> io::Result<()> {
    respond(s, status, "application/json", value.to_string().as_bytes())
}

/// The state every browser request reads and the results it adds to.
struct Service<'a> {
    /// Connection lent exclusively to each query guest or original download.
    source: &'a mut InputConnection,
    /// Logs the namespace holds.
    datasets: &'a [Dataset],
    /// Directory receiving the results.
    directory: &'a Path,
    /// Directory of the browser assets.
    assets: &'a Path,
    /// Identifier of the last result.
    sequence: u64,
    /// Module containing the line filter and its exported socket entry.
    filter_module: &'a [u8],
    /// Runtime driving the WebAssembly filter.
    runtime: RuntimeBuilder,
    /// Engine configuration shared by queries.
    filter_engine: WasmtimeEngineBuilder,
    /// Processing chunk passed to the WebAssembly filter.
    filter_chunk_bytes: u32,
}

/// Lends the CNV1 descriptor and source range, then collects selected records.
fn filter_wasm(
    module_bytes: &[u8],
    source: &mut InputConnection,
    dataset: &Dataset,
    runtime: RuntimeBuilder,
    engine_builder: &WasmtimeEngineBuilder,
    chunk: u32,
) -> io::Result<(Vec<u8>, u64, Value)> {
    let preparation = Instant::now();
    let engine = engine_builder.build().map_err(io::Error::other)?;
    let module = engine
        .load_bytes::<u32>(module_bytes)
        .map_err(io::Error::other)?;
    let template = module
        .get("converged-case".into(), "filter".into())
        .map_err(io::Error::other)?;
    let preparation_ns = preparation.elapsed().as_nanos();
    let runtime_start = Instant::now();
    let runtime = runtime.build_local().map_err(io::Error::other)?;
    let runtime_ns = runtime_start.elapsed().as_nanos();
    let (guest_side, mut host_side) = UnixStream::pair()?;
    let input_bytes = u32::try_from(dataset.bytes).map_err(io::Error::other)?;
    if input_bytes.div_ceil(4096) != dataset.blocks {
        return Err(io::Error::other(
            "log source requires its complete block range",
        ));
    }
    let requests = dataset.blocks.div_ceil(16);
    let next_id = source
        .next_id
        .checked_add(requests)
        .ok_or_else(|| io::Error::other("CNV1 request ID range exhausted"))?;
    let last_id = if requests == 0 { 0 } else { next_id - 1 };
    let metadata = [
        dataset.lba,
        u64::from(dataset.blocks),
        u64::from(input_bytes),
        u64::from(source.nsid),
        u64::from(source.next_id),
        u64::from(chunk),
    ];
    std::thread::scope(|scope| {
        let transfer = scope.spawn(move || -> io::Result<_> {
            let mut ready = [0; 20];
            host_side.read_exact(&mut ready)?;
            let input_ready = Instant::now();
            let mut output = Vec::new();
            host_side.read_to_end(&mut output)?;
            Ok((output, ready, input_ready))
        });
        let outcome: wasm_direct_core::result::Result<(
            u32,
            u128,
            Instant,
            u128,
        )> = runtime.block_on(async {
            let instance_start = Instant::now();
            let mut guest: TypedGuestWork<(i32, i32, u32), u32, _> =
                template.instantiate()?.typed()?;
            let (metadata, _) = guest.alloc(metadata)?;
            let instance_ns = instance_start.elapsed().as_nanos();
            let guest_start = Instant::now();
            let copied = guest(
                source.client.as_raw_fd(),
                guest_side.as_raw_fd(),
                metadata,
            )
            .await?;
            Ok((
                copied,
                instance_ns,
                guest_start,
                guest_start.elapsed().as_nanos(),
            ))
        });
        if let Err(error) = guest_side.shutdown(Shutdown::Both) {
            ::wasm_direct_core::tracing::warn!(
                "failed to shut the guest socket down: {error}"
            );
        }
        let transferred = transfer.join();
        let (copied, instance_ns, guest_start, guest_ns) =
            outcome.map_err(io::Error::other)?;
        let copied = u64::from(copied);
        let (output, ready, input_ready) = transferred
            .map_err(|_| io::Error::other("filter transfer thread ended"))??;
        if output.len().to_u64() != copied
            || ready[..4] != *b"CINP"
            || ready[4..8] != input_bytes.to_le_bytes()
            || ready[8..16] != (u64::from(dataset.blocks) * 4096).to_le_bytes()
            || ready[16..20] != last_id.to_le_bytes()
        {
            return Err(io::Error::other(
                "filter input range or result length differs from its completion",
            ));
        }
        source.next_id = next_id;
        Ok((
            output,
            copied,
            json!({
                "modulePreparationNs": preparation_ns,
                "runtimeSetupNs": runtime_ns,
                "guestInstantiationNs": instance_ns,
                "guestInputReadyNs": input_ready.saturating_duration_since(guest_start).as_nanos(),
                "filterGuestExecutionNs": guest_ns,
                "firstRequestId": if requests == 0 { 0 } else { metadata[4] },
                "lastRequestId": last_id,
            }),
        ))
    })
}

/// Answers one browser request: an asset, the catalog, a result, the input
/// or a search.
fn serve(mut stream: TcpStream, service: &mut Service<'_>) -> io::Result<()> {
    let req = Request::read(&mut stream)?;
    if !req.local(&stream) {
        return send_json(
            &mut stream,
            403,
            json!({"error":"local origin required"}),
        );
    }
    if wasm_direct_example_web::asset(
        &mut stream,
        &req,
        service.assets,
        &["index.html", "ui.mjs", "style.css"],
    )? {
        return Ok(());
    }
    let (route, query) = req.route.split_once('?').unwrap_or((&req.route, ""));
    if route == "/api/datasets" && req.method == Some(Method::Get) {
        return send_json(
            &mut stream,
            200,
            json!({"datasets":service.datasets.iter().map(|d|&d.metadata).collect::<Vec<_>>(),"operation":{"id":"literal-ERROR-records"}}),
        );
    }
    if let Some(id) = route.strip_prefix("/api/results/") {
        if req.method != Some(Method::Get)
            || id.is_empty()
            || !id.bytes().all(|b| b.is_ascii_digit())
        {
            return send_json(
                &mut stream,
                404,
                json!({"error":"unknown result"}),
            );
        }
        let file = service.directory.join(format!("result-{id}.log"));
        return match fs::read(file) {
            Ok(data) => {
                respond(&mut stream, 200, "application/octet-stream", &data)
            }
            Err(_) => send_json(
                &mut stream,
                404,
                json!({"error":"unknown completed result"}),
            ),
        };
    }
    let Some(api) = Api::of(route) else {
        return send_json(&mut stream, 404, json!({"error":"unknown route"}));
    };
    let method = api.method();
    if req.method != Some(method) {
        return send_json(
            &mut stream,
            405,
            json!({"error":format!("{route} takes {}", method.name())}),
        );
    }
    let params: std::collections::BTreeMap<_, _> =
        query.split('&').filter_map(|p| p.split_once('=')).collect();
    let Some(d) = service
        .datasets
        .iter()
        .find(|d| Some(d.id) == params.get("dataset").copied())
    else {
        return send_json(&mut stream, 404, json!({"error":"unknown dataset"}));
    };
    if api == Api::Query
        && params.get("operation") != Some(&"literal-ERROR-records")
    {
        return send_json(
            &mut stream,
            422,
            json!({"error":"the query takes operation literal-ERROR-records"}),
        );
    }
    if api == Api::Input {
        return match read(service.source, d) {
            Ok(bytes) => {
                respond(&mut stream, 200, "application/octet-stream", &bytes)
            }
            Err(error) => {
                send_json(&mut stream, 500, json!({"error":error.to_string()}))
            }
        };
    }
    let query_start = Instant::now();
    let (output, copied, mut timing) = filter_wasm(
        service.filter_module,
        service.source,
        d,
        service.runtime.clone(),
        &service.filter_engine,
        service.filter_chunk_bytes,
    )?;
    service.sequence += 1;
    let id = service.sequence.to_string();
    let name = format!("result-{id}.log");
    let persist_start = Instant::now();
    fs::write(service.directory.join(&name), &output)?;
    let persist_ns = persist_start.elapsed().as_nanos();
    let records = output.iter().filter(|b| **b == b'\n').count()
        + usize::from(!output.is_empty() && !output.ends_with(b"\n"));
    timing["resultPersistenceNs"] = json!(persist_ns);
    timing["queryProcessingNs"] = json!(query_start.elapsed().as_nanos());
    let ledger = json!({
        "success":true,"logicalInputBytes":d.bytes,
        "cnv1ReadPayloadBytes":u64::from(d.blocks)*4096,
        "cnv1ReadRequests":d.blocks.div_ceil(16),"resultBytes":copied,
        "filterRuntime":"Wasmtime","filterTarget":"wasm32-unknown-unknown",
        "filterExport":"converged-case/filter",
        "filterEdma":service.runtime.edma.edma_kind.to_string(),
        "filterChunkBytes":service.filter_chunk_bytes,
        "storageBackend":"dedicated-file-via-CNV1-WebAssembly",
        "inputDelivery":"CNV1 READ payload received directly into the filter's fixed guest allocation; line selection consumes the complete logical input",
        "inputOwnership":"Host owns the socket and source-range metadata; the query guest is the sole CNV1 response reader through completion",
        "hostInputStagingBytes":0,
        "hostInputStagingBasis":"Code-path buffer policy for query READ input; namespace population and original-file download have separate routes",
        "timingScopes":{
            "modulePreparationNs":"Engine and module preparation before guest instantiation",
            "runtimeSetupNs":"Creation of the asynchronous guest runtime",
            "guestInstantiationNs":"Guest instantiation and source-range metadata allocation",
            "guestInputReadyNs":"Guest entry through host observation of the input-ready marker, including guest allocation, CNV1 requests, frame parsing, padded payload reception, marker delivery and host scheduling",
            "filterGuestExecutionNs":"Guest entry through CNV1 requests and reception, record filtering, and result-socket transmission",
            "resultPersistenceNs":"Writing the selected result file",
            "queryProcessingNs":"Query processing through module and runtime preparation, guest work, result collection and persistence; HTTP response and later result download follow this interval",
            "relation":"Input-ready observation and guest execution overlap and are reported independently; query processing includes the named inner stages",
        },
        "timing":timing,
    });
    fs::write(
        service.directory.join(format!("operation-{id}.json")),
        ledger.to_string(),
    )?;
    send_json(
        &mut stream,
        200,
        json!({"id":id,"datasetId":d.id,"execution":"Wasmtime executes the ERROR line filter in WebAssembly over bytes read through the CNV1 WebAssembly service","result":{"bytes":copied,"records":records},"ledger":ledger,"download":format!("/api/results/{id}")}),
    )
}

/// Starts the backend, writes the logs, reports the page URL and serves the
/// page.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    // Print every event to the terminal
    #[cfg(feature = "tracing")]
    ::wasm_direct_core::edma::EDMABuilder::observe(
        args.runtime.edma.openark.clone(),
    );

    let workspace =
        Workspace::new(args.cargo, &args.target_dir, args.data_root);
    let filter_module = match args.filter_module {
        Some(path) => path,
        None => workspace.wasm(
            "web/converged-case",
            "wasm_direct_example_web_converged_case_guest",
        )?,
    };
    let filter_module = fs::read(filter_module)?;
    let module = match args.module {
        Some(path) => path,
        None => NvmeDemo::module(&workspace)?,
    };
    let runner = match args.runner {
        Some(path) => path,
        None => NvmeDemo::runner(&workspace)?,
    };
    let directory = match args.output {
        Some(path) => path,
        None => workspace.work_dir("converged-case")?.join("output"),
    };
    fs::create_dir(&directory)?;
    let file_bytes = match args.operations_log.as_deref() {
        Some(path) => (fs::metadata(path)?.len().div_ceil(4096) * 4096 + 4096)
            .max(16 * 1024 * 1024),
        None => 16 * 1024 * 1024,
    };
    let backend = NvmeDemo::spawn_sized(
        &runner,
        &module,
        &directory.join("namespace.bin"),
        2,
        Some(file_bytes),
    )?;
    let mut ns =
        Namespace::connect(&backend.address, backend.nsid, backend.block_size)?;
    if ns.block_size != 4096 {
        return Err("the case needs 4096-byte blocks".into());
    }
    let datasets =
        prepare(&mut ns, &directory, args.operations_log.as_deref())?;
    drop(ns);
    let mut source = InputConnection {
        client: Client::connect(
            &backend.address,
            "/nvme",
            Some("converged-nvme-v1"),
        )?,
        nsid: backend.nsid,
        next_id: 1,
    };
    let assets = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("example directory")?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let url = format!("http://{}", listener.local_addr()?);
    if let Some(path) = args.announce {
        fs::write(path, json!({"url":url,"filterRuntime":"Wasmtime","filterEdma":args.runtime.edma.edma_kind.to_string()}).to_string())?;
    }
    ::wasm_direct_core::tracing::info!(
        url = %format_args!("http://{}", listener.local_addr()?),
        "the page serves"
    );
    let mut service = Service {
        source: &mut source,
        datasets: &datasets,
        directory: &directory,
        assets,
        sequence: 0,
        filter_module: &filter_module,
        runtime: args.runtime,
        filter_engine: args.filter_engine,
        filter_chunk_bytes: args.filter_chunk_bytes,
    };
    for stream in listener.incoming() {
        if let Err(error) = serve(stream?, &mut service) {
            ::wasm_direct_core::tracing::warn!(%error, "request failed");
        }
    }
    Ok(())
}

/// A query route of the service.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Api {
    Query,
    Input,
}

impl Api {
    /// The query route `route` names.
    fn of(route: &str) -> Option<Self> {
        match route {
            "/api/query" => Some(Self::Query),
            "/api/input" => Some(Self::Input),
            _ => None,
        }
    }

    /// The method the route takes.
    const fn method(self) -> Method {
        match self {
            Self::Query => Method::Post,
            Self::Input => Method::Get,
        }
    }
}
