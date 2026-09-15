use converged_nvme_websocket_runner::{Namespace, protocol::*};
use example_web::{
    Request, digest,
    json::{self, Value, json},
    respond,
};
use std::{
    fs,
    io::{self, BufRead},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};
struct Backend(Child);
impl Drop for Backend {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
struct Dataset {
    metadata: Value,
    lba: u64,
    blocks: u32,
}
fn policy() -> Value {
    json!({"id":"minimize-user-payload-v1","choice":"offload","objective":"logical bytes across holder HTTP service -> user boundary","sync":"immutable datasets; no update journal"})
}
fn fixture() -> Vec<u8> {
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
        let row = format!(
            "2026-09-15T00:00:00Z row={i:06} service=payments {severity} request={i} "
        );
        text.push_str(&row);
        text.push_str(&"x".repeat(127 - row.len()));
        text.push('\n');
    }
    text.push_str("long-record ");
    text.push_str(&"x".repeat(200000));
    text.push_str(" ERROR UTF-8 장애\nINFO error lowercase does not match\n\nERROR final record without LF");
    text.into_bytes()
}
fn prepare(ns: &mut Namespace, directory: &Path) -> io::Result<Vec<Dataset>> {
    let mut datasets = vec![];
    let mut lba = 0;
    for (id, name, data) in [
        (
            "operations",
            "Payments operating log (generated fixture)",
            fixture(),
        ),
        (
            "healthy",
            "Healthy log (generated fixture)",
            b"2026-09-15 INFO healthy\n2026-09-15 WARN retry\n".to_vec(),
        ),
    ] {
        fs::write(directory.join(format!("{id}.log")), &data)?;
        let mut padded = data.clone();
        padded.resize(data.len().div_ceil(4096) * 4096, 0);
        let blocks = (padded.len() / 4096) as u32;
        for (index, chunk) in padded.chunks(MAX_DATA).enumerate() {
            ns.exchange(
                WRITE,
                lba + (index * MAX_DATA / 4096) as u64,
                (chunk.len() / 4096) as u32,
                chunk,
            )?;
        }
        let hash = digest(&data);
        datasets.push(Dataset{metadata:json!({"id":id,"name":name,"bytes":data.len(),"sha256":hash,"version":hash,"ready":true,"operation":"literal-ERROR-records","target":"native-rust","storage":"dedicated-file-via-Rust-Wasm-CNV1"}),lba,blocks});
        lba += u64::from(blocks);
    }
    ns.exchange(FLUSH, 0, 0, &[])?;
    let disk = fs::read(directory.join("namespace.bin"))?;
    for d in &datasets {
        let start = d.lba as usize * 4096;
        let size = d.metadata["bytes"].as_u64().unwrap() as usize;
        if digest(&disk[start..start + size]) != d.metadata["sha256"] {
            return Err(io::Error::other(
                "independent fixture readback failed",
            ));
        }
    }
    Ok(datasets)
}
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
    bytes.truncate(d.metadata["bytes"].as_u64().unwrap() as usize);
    if digest(&bytes) != d.metadata["sha256"] {
        return Err(io::Error::other("immutable dataset digest mismatch"));
    }
    Ok(bytes)
}
fn send_json(s: &mut TcpStream, status: u16, value: Value) -> io::Result<()> {
    respond(s, status, "application/json", value.to_string().as_bytes())
}
fn serve(
    mut stream: TcpStream,
    ns: &mut Namespace,
    datasets: &[Dataset],
    directory: &Path,
    sequence: &mut u64,
) -> io::Result<()> {
    let req = Request::read(&mut stream)?;
    if !req.local(&stream) {
        return send_json(
            &mut stream,
            403,
            json!({"error":"local origin required"}),
        );
    }
    if example_web::asset(
        &mut stream,
        &req,
        Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap(),
        &["index.html", "ui.mjs", "style.css"],
    )? {
        return Ok(());
    }
    let (route, query) = req.route.split_once('?').unwrap_or((&req.route, ""));
    if route == "/api/datasets" && req.method == "GET" {
        return send_json(
            &mut stream,
            200,
            json!({"datasets":datasets.iter().map(|d|&d.metadata).collect::<Vec<_>>(),"operation":{"id":"literal-ERROR-records","target":"native-rust"},"policy":policy()}),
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
        let file = directory.join(format!("result-{id}.log"));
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
    if req.method != if route == "/api/query" { "POST" } else { "GET" } {
        return send_json(
            &mut stream,
            405,
            json!({"error":"unsupported method"}),
        );
    }
    let params: std::collections::BTreeMap<_, _> =
        query.split('&').filter_map(|p| p.split_once('=')).collect();
    let Some(d) = datasets.iter().find(|d| {
        Some(d.metadata["id"].as_str().unwrap())
            == params.get("dataset").copied()
    }) else {
        return send_json(&mut stream, 404, json!({"error":"unknown dataset"}));
    };
    if params.get("version").copied() != d.metadata["version"].as_str() {
        return send_json(
            &mut stream,
            409,
            json!({"error":"dataset version changed; select it again"}),
        );
    }
    if route == "/api/query"
        && (params.get("operation") != Some(&"literal-ERROR-records")
            || params.get("target") != Some(&"native-rust"))
    {
        return send_json(
            &mut stream,
            422,
            json!({"error":"unsupported operation/target"}),
        );
    }
    let bytes = match read(ns, d) {
        Ok(v) => v,
        Err(e) => {
            return send_json(&mut stream, 500, json!({"error":e.to_string()}));
        }
    };
    if route == "/api/input" {
        return respond(&mut stream, 200, "application/octet-stream", &bytes);
    }
    let mut output = vec![];
    let checksum = converged_case_guest::filter(&bytes[..], &mut output, 65536)
        .map_err(io::Error::other)?;
    *sequence += 1;
    let id = sequence.to_string();
    let name = format!("result-{id}.log");
    fs::write(directory.join(&name), &output)?;
    let records = output.iter().filter(|b| **b == b'\n').count()
        + usize::from(!output.is_empty() && !output.ends_with(b"\n"));
    let ledger = json!({"inputVerified":true,"success":true,"logicalInputBytes":bytes.len(),"cnv1ReadPayloadBytes":u64::from(d.blocks)*4096,"cnv1ReadRequests":d.blocks.div_ceil(16),"offloadResultBytes":output.len()});
    fs::write(
        directory.join(format!("operation-{id}.json")),
        ledger.to_string(),
    )?;
    send_json(
        &mut stream,
        200,
        json!({"id":id,"datasetId":d.metadata["id"],"version":d.metadata["version"],"execution":"native Rust filter on this data-holder host; reads through Rust/Wasm CNV1","result":{"bytes":output.len(),"records":records,"sha256":digest(&output),"nativePolyasmExampleByteSum":checksum},"ledger":ledger,"policy":policy(),"download":format!("/api/results/{id}")}),
    )
}
use clap::Parser;
#[derive(Parser)]
struct Args {
    #[arg(env = "EXAMPLE_CNV1_RUNNER")]
    runner: Option<PathBuf>,
    #[arg(env = "EXAMPLE_CNV1_MODULE")]
    module: Option<PathBuf>,
    #[arg(env = "EXAMPLE_CASE_OUTPUT")]
    output: Option<PathBuf>,
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let module = match args.module {
        Some(path) => path,
        None => example_runner::wasm(
            "web/converged-nvme-websocket",
            "converged_nvme_websocket_guest",
        )?,
    };
    let runner = match args.runner {
        Some(path) => path,
        None => {
            example_runner::build(
                "examples/web/converged-nvme-websocket/runner/Cargo.toml",
                &["--bin", "converged-nvme-websocket-runner"],
            )?;
            example_runner::target()
                .join("release/converged-nvme-websocket-runner")
        }
    };
    let directory = match args.output {
        Some(path) => path,
        None => example_runner::work_dir("converged-case")?.join("output"),
    };
    fs::create_dir(&directory)?;
    let mut child = Backend(
        Command::new(runner)
            .arg("--module")
            .arg(module)
            .arg("--fixture-new")
            .arg(directory.join("namespace.bin"))
            .arg("--connections")
            .arg("1")
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?,
    );
    let stdout = child.0.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut announced = false;
        for line in io::BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if !announced {
                if let Ok(info) = json::from_str::<Value>(&line) {
                    if info["event"] == "listening" {
                        let _ = tx.send(info);
                        announced = true;
                    }
                }
            }
        }
    });
    let ready = rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .map_err(|_| "backend failed to start within 30 seconds")?;
    let mut ns = Namespace::connect(
        ready["address"].as_str().ok_or("missing address")?,
        ready["nsid"].as_u64().ok_or("missing nsid")? as u32,
        ready["blockSize"].as_u64().ok_or("missing block size")? as u32,
    )?;
    if ns.block_size != 4096 {
        return Err("case fixture requires 4096-byte blocks".into());
    }
    let datasets = prepare(&mut ns, &directory)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    println!("http://{}", listener.local_addr()?);
    let mut sequence = 0;
    for stream in listener.incoming() {
        if let Err(e) =
            serve(stream?, &mut ns, &datasets, &directory, &mut sequence)
        {
            eprintln!("{e}");
        }
    }
    Ok(())
}
