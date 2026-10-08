#[path = "../../guest/src/disk_input_check.rs"]
mod disk_input_check;
#[path = "../../guest/src/disk_service.rs"]
mod disk_service;
#[path = "../../guest/src/disk_store.rs"]
mod disk_store;
#[path = "../../guest/src/durable.rs"]
mod durable;
#[path = "../../guest/src/durable_bench.rs"]
mod durable_bench;
#[path = "../../guest/src/engine.rs"]
mod engine;
#[path = "../../guest/src/files.rs"]
mod files;
#[path = "../../guest/src/input_check.rs"]
mod input_check;
mod prepare;
#[path = "../../guest/src/service.rs"]
mod service;
#[path = "../../guest/src/snapshot_stream.rs"]
mod snapshot_stream;
#[path = "../../guest/src/spill.rs"]
mod spill;
#[path = "../../guest/src/transport.rs"]
mod transport;
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = wasm_direct_example_base::arguments();
    if args.len() == 1 {
        args.push("check".into());
    }
    if prepare::command(&args)?
        || disk_service::command(&args)?
        || snapshot_stream::command(&args)?
        || files::command(&args)?
        || service::command(&args)?
        || spill::command(&args)?
    {
        return Ok(());
    }
    if args.get(1).map(String::as_str) == Some("check-disk-input") {
        let counts = disk_input_check::run(
            std::path::Path::new(args.get(2).ok_or("input path")?),
            std::path::Path::new(args.get(3).ok_or("new output path")?),
        )?;
        println!(
            "PASS: every local/remote SQL row through three changes and restart: {counts:?}; no performance timings"
        );
        return Ok(());
    }
    if args.get(1).map(String::as_str) == Some("check-durable") {
        let path = args.get(2).ok_or("check-durable EXISTING_ARTIFACT_ROOT")?;
        let n = durable_bench::check(std::path::Path::new(path))
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        println!(
            "PASS: {n} exact durable TCP strategy/cycle observations and source/replica restart; timings not published"
        );
        return Ok(());
    }
    if args.get(1).map(String::as_str) == Some("check-input") {
        let root = args.get(2).ok_or("check-input PREPARED_INPUT_DIRECTORY")?;
        let counts = input_check::run(std::path::Path::new(root))?;
        println!(
            "PASS: exact SQL rows at bootstrap and three committed mutation/pipeline cycles: {counts:?}; local replica, remote multirow query, source and replica restart; no performance timings"
        );
        return Ok(());
    }
    transport::command_args(&args)
}
