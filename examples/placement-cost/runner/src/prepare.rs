//! TPC-H input preparation, owned by the Rust runner rather than a script.
use std::{
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

fn run(mut command: Command, log: &Path) -> io::Result<()> {
    let output: File =
        OpenOptions::new().write(true).create_new(true).open(log)?;
    let status = command
        .stdout(Stdio::from(output.try_clone()?))
        .stderr(Stdio::from(output))
        .status()?;
    if !status.success() {
        return Err(io::Error::other(format!(
            "input preparation failed ({status}); inspect {}",
            log.display()
        )));
    }
    Ok(())
}

pub fn command(args: &[String]) -> io::Result<bool> {
    if args.get(1).map(String::as_str) != Some("prepare-tpch") {
        return Ok(false);
    }
    if !(4..=6).contains(&args.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "prepare-tpch SCALE NEW_OUTPUT_DIRECTORY [TPCHGEN_CLI] [PARQUET_RUNNER]",
        ));
    }
    let scale = args[2]
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v > 0.0)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "scale must be finite and positive",
            )
        })?;
    let output = Path::new(&args[3]);
    let generator = args.get(4).map(String::as_str).unwrap_or("tpchgen-cli");
    let adapter = args.get(5).map(PathBuf::from).unwrap_or(
        wasm_direct_example_base::current_executable()?
            .with_file_name("wasm-direct-example-placement-cost-parquet"),
    );
    fs::create_dir(output)?;
    let mut generation = Command::new(generator);
    generation
        .args([
            "parquet",
            "-s",
            &scale.to_string(),
            "-T",
            "lineitem",
            "-T",
            "orders",
            "-n",
            "2",
            "--compression",
            "UNCOMPRESSED",
            "--output-dir",
        ])
        .arg(output)
        .arg("--no-progress");
    run(generation, &output.join("generation.log"))?;
    let mut import = Command::new(adapter);
    import
        .arg("--left")
        .arg(output.join("lineitem.parquet"))
        .args([
            "--left-key",
            "l_orderkey",
            "--left-value",
            "l_extendedprice",
            "--right",
        ])
        .arg(output.join("orders.parquet"))
        .args([
            "--right-key",
            "o_orderkey",
            "--right-value",
            "o_totalprice",
            "--output",
        ])
        .arg(output.join("selected.pcd"));
    run(import, &output.join("import.log"))?;
    println!("prepared {}", output.join("selected.pcd").display());
    Ok(true)
}
