use clap::Parser;
#[derive(Parser)]
struct Args {
    #[arg(default_value = "bench", value_parser = ["bench"])]
    command: String,
    #[arg(env = "EXAMPLE_WASM_DIRECT")]
    executable: Option<std::path::PathBuf>,
    #[arg(env = "EXAMPLE_PLACEMENT_ONLINE_GUEST")]
    module: Option<std::path::PathBuf>,
    #[arg(env = "EXAMPLE_ONLINE_OUTPUT")]
    output: Option<std::path::PathBuf>,
    #[arg(long, env = "ONLINE_REPETITIONS", default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..))]
    repetitions: u32,
}
use std::{fs, io, process::Command};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let executable = match args.executable {
        Some(path) => path,
        None => {
            wasm_direct_example_base::build(
                "crates/wasm-direct/Cargo.toml",
                &["--no-default-features", "--features", "bench"],
            )?;
            wasm_direct_example_base::target().join("release/wasm-direct")
        }
    };
    let module = match args.module {
        Some(path) => path,
        None => {
            wasm_direct_example_base::build(
                "examples/placement-online/guest/Cargo.toml",
                &["--features", "std"],
            )?;
            wasm_direct_example_base::target()
                .join("release/libplacement_online_guest.so")
        }
    };
    let root = match args.output {
        Some(path) => path,
        None => wasm_direct_example_base::work_dir("placement-online")?
            .join("output"),
    };
    fs::create_dir(&root)?;
    let repetitions = args.repetitions as usize;
    let policies = ["pull", "offload", "sync", "myopic", "credit"];
    for repetition in 0..repetitions {
        for scenario in ["sparse", "dense", "alternating", "burst", "churn"] {
            for offset in 0..policies.len() {
                let policy = policies[(offset + repetition) % policies.len()];
                let output =
                    root.join(format!("{scenario}-{policy}-{repetition}"));
                let stdout =
                    fs::File::create(root.join(format!(
                        "{scenario}-{policy}-{repetition}.stdout"
                    )))?;
                let stderr =
                    fs::File::create(root.join(format!(
                        "{scenario}-{policy}-{repetition}.stderr"
                    )))?;
                let status = Command::new(&executable)
                    .arg("bench")
                    .arg(&module)
                    .args([
                        "--namespace",
                        "placement",
                        "--name",
                        "online",
                        "--oneshot",
                    ])
                    .env("ONLINE_OUTPUT", &output)
                    .env("ONLINE_SCENARIO", scenario)
                    .env("ONLINE_POLICY", policy)
                    .stdout(stdout)
                    .stderr(stderr)
                    .status()?;
                fs::write(
                    root.join(format!("{scenario}-{policy}-{repetition}.exit")),
                    format!("{status}\n"),
                )?;
                if !status.success() {
                    return Err(io::Error::other(format!(
                        "failed: {}",
                        output.display()
                    ))
                    .into());
                }
                println!(
                    "complete {scenario} {policy} repetition {repetition}"
                );
            }
        }
    }
    Ok(())
}
