use std::{fs, path::PathBuf, process::Command};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut a = wasm_direct_example_base::arguments();
    if a.len() == 1 {
        let executable =
            match wasm_direct_example_base::setting_os("EXAMPLE_WASM_DIRECT") {
                Some(path) => PathBuf::from(path),
                None => {
                    wasm_direct_example_base::build(
                        "crates/wasm-direct/Cargo.toml",
                        &["--no-default-features", "--features", "bench"],
                    )?;
                    wasm_direct_example_base::target()
                        .join("release/wasm-direct")
                }
            };
        wasm_direct_example_base::build(
            "examples/retention-copy/guest/Cargo.toml",
            &["--features", "std"],
        )?;
        a.extend([
            "bench".into(),
            executable.to_string_lossy().into_owned(),
            wasm_direct_example_base::target()
                .join("release/libretention_copy_guest.so")
                .to_string_lossy()
                .into_owned(),
            wasm_direct_example_base::work_dir("retention-copy")?
                .join("output")
                .to_string_lossy()
                .into_owned(),
        ]);
    }
    if a.len() != 5 || a[1] != "bench" {
        return Err("usage: wasm-direct-example-retention-copy bench WASM_DIRECT GUEST_SO NEW_OUTPUT_ROOT".into());
    }
    let root = PathBuf::from(&a[4]);
    fs::create_dir(&root)?;
    let reps: usize =
        wasm_direct_example_base::setting("RETENTION_REPETITIONS")
            .unwrap_or("5".into())
            .parse()?;
    let policies = ["zero", "eager", "smallest", "group"];
    for rep in 0..reps {
        for batch in [8, 16, 32, 64] {
            for width in [1024, 8192] {
                for k in 0..policies.len() {
                    let policy = policies[(k + rep) % policies.len()];
                    let name = format!("{batch}-{width}-{policy}-{rep}");
                    let result = root.join(&name);
                    let output = Command::new(&a[2])
                        .arg("bench")
                        .arg(&a[3])
                        .args([
                            "--namespace",
                            "retention",
                            "--name",
                            "batch-stream",
                            "--oneshot",
                        ])
                        .env("RETENTION_OUTPUT", &result)
                        .env("RETENTION_POLICY", policy)
                        .env("RETENTION_BATCH", batch.to_string())
                        .env("RETENTION_VIEW", width.to_string())
                        .output();
                    match output {
                        Ok(o) => {
                            fs::write(
                                root.join(format!("{name}.stdout")),
                                o.stdout,
                            )?;
                            fs::write(
                                root.join(format!("{name}.stderr")),
                                o.stderr,
                            )?;
                            fs::write(
                                root.join(format!("{name}.exit")),
                                o.status.to_string(),
                            )?;
                            if !o.status.success() {
                                return Err(format!("failed {name}").into());
                            }
                        }
                        Err(e) => {
                            fs::write(
                                root.join(format!("{name}.failure")),
                                e.to_string(),
                            )?;
                            return Err(e.into());
                        }
                    }
                    println!("complete {name}");
                }
            }
        }
    }
    Ok(())
}
