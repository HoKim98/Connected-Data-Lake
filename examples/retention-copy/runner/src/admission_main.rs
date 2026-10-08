use std::{fs, path::PathBuf, process::Command};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let a: Vec<_> = wasm_direct_example_base::arguments();
    if a.len() != 4 {
        return Err("usage: retention-admission-runner WASM_DIRECT GUEST_SO NEW_OUTPUT_ROOT".into());
    }
    let root = PathBuf::from(&a[3]);
    fs::create_dir(&root)?;
    let reps: usize =
        wasm_direct_example_base::setting("RETENTION_REPETITIONS")
            .unwrap_or("10".into())
            .parse()?;
    let policy_text = wasm_direct_example_base::setting("RETENTION_POLICIES")
        .unwrap_or("zero,eager,smallest,group,headroom".into());
    let policies: Vec<_> = policy_text.split(',').collect();
    for rep in 0..reps {
        for batch in [32usize, 64] {
            for profile in
                ["ascending", "descending", "alternating", "shuffled"]
            {
                let mut costs: Vec<_> = (0..batch - 1)
                    .map(|i| {
                        let small = match profile {
                            "ascending" => i < batch / 2,
                            "descending" => i >= batch / 2,
                            "alternating" => i % 2 == 0,
                            _ => (i * 17 + 11) % batch < batch / 2,
                        };
                        1024 + if small { 1024 } else { 8192 }
                    })
                    .collect();
                costs.sort_unstable();
                let boundary: usize = costs.iter().take(batch - 16).sum();
                for (mode, reserve) in [
                    ("below", boundary - 1),
                    ("exact", boundary),
                    ("ample", 1048576),
                ] {
                    for k in 0..policies.len() {
                        let policy = policies[(k + rep) % policies.len()];
                        let name =
                            format!("{batch}-{profile}-{mode}-{policy}-{rep}");
                        let o = Command::new(&a[1])
                            .arg("bench")
                            .arg(&a[2])
                            .args([
                                "--namespace",
                                "retention",
                                "--name",
                                "admission",
                                "--oneshot",
                            ])
                            .env("RETENTION_OUTPUT", root.join(&name))
                            .env("RETENTION_POLICY", policy)
                            .env("RETENTION_BATCH", batch.to_string())
                            .env("RETENTION_PROFILE", profile)
                            .env("RETENTION_RESERVE", reserve.to_string())
                            .output();
                        match o {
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
