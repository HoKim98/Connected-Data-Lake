use std::{fs, path::PathBuf, process::Command};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let a = wasm_direct_example_base::arguments();
    if a.len() != 5 {
        return Err("usage: retention-dataset-runner WASM_DIRECT GUEST_SO INPUT_ROWS NEW_OUTPUT".into());
    }
    let root = PathBuf::from(&a[4]);
    fs::create_dir(&root)?;
    let reps: usize =
        wasm_direct_example_base::setting("RETENTION_REPETITIONS")
            .unwrap_or("3".into())
            .parse()?;
    let policies = ["zero", "eager", "headroom", "group"];
    for rep in 0..reps {
        for batch in [32, 64] {
            for minimum in [4000000, 6000000] {
                for mode in ["exact", "ample"] {
                    for k in 0..policies.len() {
                        let policy = policies[(rep + k) % policies.len()];
                        let name =
                            format!("{batch}-{minimum}-{mode}-{policy}-{rep}");
                        let output = Command::new(&a[1])
                            .arg("bench")
                            .arg(&a[2])
                            .args([
                                "--namespace",
                                "retention",
                                "--name",
                                "dataset",
                                "--oneshot",
                            ])
                            .env("RETENTION_INPUT", &a[3])
                            .env("RETENTION_OUTPUT", root.join(&name))
                            .env("RETENTION_BATCH", batch.to_string())
                            .env("RETENTION_MINIMUM", minimum.to_string())
                            .env("RETENTION_RESERVE_MODE", mode)
                            .env("RETENTION_POLICY", policy)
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
                        println!("recorded {name}");
                    }
                }
            }
        }
    }
    Ok(())
}
