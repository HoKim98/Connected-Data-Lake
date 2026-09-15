use std::{env, fs, io, path::PathBuf, process::Command};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().collect();
    if args.len() != 5 || args[1] != "bench" {
        return Err("usage: placement-online-runner bench WASM_DIRECT GUEST_SO NEW_OUTPUT_ROOT".into());
    }
    let root = PathBuf::from(&args[4]);
    fs::create_dir(&root)?;
    let repetitions: usize = env::var("ONLINE_REPETITIONS")
        .unwrap_or("3".into())
        .parse()?;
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
                let status = Command::new(&args[2])
                    .arg("bench")
                    .arg(&args[3])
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
