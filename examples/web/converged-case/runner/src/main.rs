//! Searches generated logs where a CNV1 backend holds them and serves the
//! matching records to a browser.

use std::{
    fs, io,
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
};

use clap::Parser;
use wasm_direct_core::primitive::U64Primitive;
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

    /// Log level and export of every event the server records.
    #[cfg(feature = "tracing")]
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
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
fn prepare(ns: &mut Namespace, directory: &Path) -> io::Result<Vec<Dataset>> {
    let mut datasets = vec![];
    let mut lba = 0;
    for (id, name, data) in [
        (
            "operations",
            "Payments operating log (generated)",
            operations_log(),
        ),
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
    let bytes = match read(service.ns, d) {
        Ok(v) => v,
        Err(e) => {
            return send_json(&mut stream, 500, json!({"error":e.to_string()}));
        }
    };
    if route == "/api/input" {
        return respond(&mut stream, 200, "application/octet-stream", &bytes);
    }
    let mut output = vec![];
    let copied = wasm_direct_example_web_converged_case_guest::filter(
        &bytes[..],
        &mut output,
        65536,
    )
    .map_err(io::Error::other)?;
    service.sequence += 1;
    let id = service.sequence.to_string();
    let name = format!("result-{id}.log");
    fs::write(service.directory.join(&name), &output)?;
    let records = output.iter().filter(|b| **b == b'\n').count()
        + usize::from(!output.is_empty() && !output.ends_with(b"\n"));
    let ledger = json!({"success":true,"logicalInputBytes":bytes.len(),"cnv1ReadPayloadBytes":u64::from(d.blocks)*4096,"cnv1ReadRequests":d.blocks.div_ceil(16),"resultBytes":copied});
    fs::write(
        service.directory.join(format!("operation-{id}.json")),
        ledger.to_string(),
    )?;
    send_json(
        &mut stream,
        200,
        json!({"id":id,"datasetId":d.id,"execution":"the ERROR filter guest searches the log the Rust/Wasm CNV1 backend reads back","result":{"bytes":copied,"records":records},"ledger":ledger,"download":format!("/api/results/{id}")}),
    )
}

/// Starts the backend, writes the logs, reports the page URL and serves the
/// page.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    // Print every event to the terminal
    #[cfg(feature = "tracing")]
    ::wasm_direct_core::edma::EDMABuilder::observe(args.runtime.edma.openark);

    let workspace =
        Workspace::new(args.cargo, &args.target_dir, args.data_root);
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
    let backend =
        NvmeDemo::spawn(&runner, &module, &directory.join("namespace.bin"), 1)?;
    let mut ns =
        Namespace::connect(&backend.address, backend.nsid, backend.block_size)?;
    if ns.block_size != 4096 {
        return Err("the case needs 4096-byte blocks".into());
    }
    let datasets = prepare(&mut ns, &directory)?;
    let assets = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("example directory")?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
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
    };
    for stream in listener.incoming() {
        if let Err(error) = serve(stream?, &mut service) {
            ::wasm_direct_core::tracing::warn!(%error, "request failed");
        }
    }
    Ok(())
}
