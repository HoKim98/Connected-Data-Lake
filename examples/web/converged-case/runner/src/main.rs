//! Searches generated logs where a CNV1 backend holds them and serves the
//! matching records to a browser.

use std::{
    fs,
    io::{self, Read, Write},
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
    primitive::U64Primitive,
};
use wasm_direct_example_web::{
    Request,
    demo::NvmeDemo,
    json::{Value, json},
    respond,
    workspace::Workspace,
};
use wasm_direct_example_web_converged_nvme_websocket::{
    Namespace, protocol::*,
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

/// Reads one log back through CNV1.
fn read(ns: &mut Namespace, d: &Dataset) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    for block in (0..d.blocks).step_by(16) {
        bytes.extend(ns.exchange(
            READ,
            d.lba + u64::from(block),
            (d.blocks - block).min(16),
            &[],
        )?);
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
    /// Namespace holding the logs.
    ns: &'a mut Namespace,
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

/// Runs the shared filter inside a Wasmtime guest, exchanging bytes through
/// a socket pair held open for the complete guest call.
fn filter_wasm(
    module_bytes: &[u8],
    input: &[u8],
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
    let input_bytes = u32::try_from(input.len()).map_err(io::Error::other)?;
    std::thread::scope(|scope| {
        let transfer = scope.spawn(move || -> io::Result<Vec<u8>> {
            host_side.write_all(input)?;
            host_side.shutdown(Shutdown::Write)?;
            let mut output = Vec::new();
            host_side.read_to_end(&mut output)?;
            Ok(output)
        });
        let outcome: wasm_direct_core::result::Result<(u32, u128, u128)> =
            runtime.block_on(async {
                let instance_start = Instant::now();
                let mut guest: TypedGuestWork<(i32, u32, u32), u32, _> =
                    template.instantiate()?.typed()?;
                let instance_ns = instance_start.elapsed().as_nanos();
                let guest_start = Instant::now();
                let copied =
                    guest(guest_side.as_raw_fd(), input_bytes, chunk).await?;
                Ok((copied, instance_ns, guest_start.elapsed().as_nanos()))
            });
        let _ = guest_side.shutdown(Shutdown::Both);
        let (copied, instance_ns, guest_ns) =
            outcome.map_err(io::Error::other)?;
        let copied = u64::from(copied);
        let output = transfer
            .join()
            .map_err(|_| io::Error::other("filter transfer thread ended"))??;
        if output.len().to_u64() != copied {
            return Err(io::Error::other(
                "filter result length differs from its completion",
            ));
        }
        Ok((
            output,
            copied,
            json!({
                "modulePreparationNs": preparation_ns,
                "runtimeSetupNs": runtime_ns,
                "guestInstantiationNs": instance_ns,
                "filterGuestExecutionNs": guest_ns,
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
    if route == "/api/datasets" && req.method == "GET" {
        return send_json(
            &mut stream,
            200,
            json!({"datasets":service.datasets.iter().map(|d|&d.metadata).collect::<Vec<_>>(),"operation":{"id":"literal-ERROR-records"}}),
        );
    }
    if let Some(id) = route.strip_prefix("/api/results/") {
        if req.method != "GET"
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
    if !["/api/query", "/api/input"].contains(&route) {
        return send_json(&mut stream, 404, json!({"error":"unknown route"}));
    }
    let method = if route == "/api/query" { "POST" } else { "GET" };
    if req.method != method {
        return send_json(
            &mut stream,
            405,
            json!({"error":format!("{route} takes {method}")}),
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
    if route == "/api/query"
        && params.get("operation") != Some(&"literal-ERROR-records")
    {
        return send_json(
            &mut stream,
            422,
            json!({"error":"the query takes operation literal-ERROR-records"}),
        );
    }
    let query_start = Instant::now();
    let block_start = Instant::now();
    let bytes = match read(service.ns, d) {
        Ok(v) => v,
        Err(e) => {
            return send_json(&mut stream, 500, json!({"error":e.to_string()}));
        }
    };
    let block_read_ns = block_start.elapsed().as_nanos();
    if route == "/api/input" {
        return respond(&mut stream, 200, "application/octet-stream", &bytes);
    }
    let (output, copied, mut timing) = filter_wasm(
        service.filter_module,
        &bytes,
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
    timing["blockReadNs"] = json!(block_read_ns);
    timing["resultPersistenceNs"] = json!(persist_ns);
    timing["queryProcessingNs"] = json!(query_start.elapsed().as_nanos());
    let ledger = json!({"success":true,"logicalInputBytes":bytes.len(),"cnv1ReadPayloadBytes":u64::from(d.blocks)*4096,"cnv1ReadRequests":d.blocks.div_ceil(16),"resultBytes":copied,"filterRuntime":"Wasmtime","filterTarget":"wasm32-unknown-unknown","filterExport":"converged-case/filter","filterEdma":service.runtime.edma.edma_kind.to_string(),"filterChunkBytes":service.filter_chunk_bytes,"storageBackend":"dedicated-file-via-CNV1-WebAssembly","timing":timing});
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
        1,
        Some(file_bytes),
    )?;
    let mut ns =
        Namespace::connect(&backend.address, backend.nsid, backend.block_size)?;
    if ns.block_size != 4096 {
        return Err("the case needs 4096-byte blocks".into());
    }
    let datasets =
        prepare(&mut ns, &directory, args.operations_log.as_deref())?;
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
        ns: &mut ns,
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
