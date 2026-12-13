use std::{
    collections::BTreeSet,
    fs, io,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

use clap::{Args, Parser, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Official Furiosa models through the workspace inference services and the
/// RNGD runner
#[derive(Parser)]
struct Cli {
    #[arg(long, env = "RNGD_NODE")]
    node: Option<String>,
    #[arg(long, env = "FURIOSA_MODELS_DIR")]
    models: PathBuf,
    /// An installed SDK environment or a directory of installed SDKs.
    #[arg(long, env = "FURIOSA_SDKS_DIR")]
    sdks: PathBuf,
    #[arg(long, env = "FURIOSA_MODEL_CACHE", value_delimiter = ',')]
    model_cache: Vec<PathBuf>,
    #[arg(
        long,
        env = "FURIOSA_WORK_DIR",
        default_value = "target/furiosa-inference"
    )]
    work: PathBuf,
    #[arg(long, default_value_t = 16)]
    jobs: usize,
    /// eDMA and event output of the runner.
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    Catalog {
        #[arg(long)]
        local: bool,
        #[arg(long)]
        hugging_face: bool,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    Run(Box<Run>),
}

#[derive(Args)]
struct Run {
    #[arg(long = "model")]
    models: Vec<String>,
    #[arg(long, default_value = "polyasm-stage1-llvm")]
    toolchain: String,
    #[arg(long)]
    target: Option<String>,
    #[arg(long, default_value_t = 8)]
    blocks: usize,
    #[arg(long, default_value_t = 2)]
    warmup_blocks: usize,
    #[arg(long, default_value_t = 8)]
    requests: usize,
    #[arg(long, default_value_t = 2)]
    warmup: usize,
    #[arg(long, default_value = "32,128")]
    prompt_length: String,
    #[arg(long, default_value = "4,16")]
    max_tokens: String,
    #[arg(long, default_value = "1,2")]
    concurrency: String,
    #[arg(long = "gateway-argument", allow_hyphen_values = true)]
    gateway_arguments: Vec<String>,
    /// Disjoint card numbers per concurrent model, repeatable (e.g. 0,1).
    #[arg(long = "npu-group")]
    npu_groups: Vec<String>,
    #[arg(long)]
    out: PathBuf,
}

#[derive(Clone, Serialize, Deserialize)]
struct Model {
    name: String,
    family: String,
    endpoint: String,
    directory: PathBuf,
    sdk: PathBuf,
    source: Vec<PathBuf>,
    parameters: Vec<PathBuf>,
    artifacts: Vec<PathBuf>,
    parameter_bytes: u64,
}

struct Service {
    model: String,
    package: String,
}

impl Cli {
    fn remote_node(&self) -> io::Result<&str> {
        self.node
            .as_deref()
            .filter(|node| !node.is_empty())
            .ok_or_else(|| {
                io::Error::other("remote execution needs --node or RNGD_NODE")
            })
    }
}

fn directories(root: &Path) -> io::Result<Vec<PathBuf>> {
    let mut paths = fs::read_dir(root)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<Vec<_>>>()?;
    paths.sort();
    Ok(paths)
}

fn sdk_release(path: &Path) -> Option<&str> {
    path.file_name()?.to_str()?.strip_prefix("furiosa-llm-")
}

fn release_order(release: &str) -> ([u32; 3], bool, u32) {
    let mut numbers = release.split(|c: char| !c.is_ascii_digit());
    let components = core::array::from_fn(|_| {
        numbers
            .next()
            .and_then(|part| part.parse().ok())
            .unwrap_or(0)
    });
    let stable = release
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.');
    let revision = numbers.find_map(|part| part.parse().ok()).unwrap_or(0);
    (components, stable, revision)
}

fn select_sdk(
    root: &Path,
    model: &str,
    published_releases: &BTreeSet<String>,
) -> io::Result<PathBuf> {
    if root.join("lib").is_dir() {
        return Ok(root.to_path_buf());
    }
    let series = model.rsplit_once("-v").map(|(_, version)| version);
    directories(root)?
        .into_iter()
        .filter_map(|path| {
            let release = sdk_release(&path)?;
            let matches = if published_releases.is_empty() {
                series.is_none_or(|series| {
                    release == series
                        || release
                            .strip_prefix(series)
                            .is_some_and(|rest| rest.starts_with('.'))
                })
            } else {
                published_releases.contains(release)
            };
            matches.then_some((release_order(release), path))
        })
        .max()
        .map(|(_, path)| path)
        .ok_or_else(|| {
            io::Error::other(format!("no installed SDK matches {model}"))
        })
}

fn catalog(cli: &Cli) -> io::Result<Vec<Model>> {
    let account_dir = wasm_direct_example_base::working_directory()?;
    let mut models = Vec::new();
    let mut candidates = directories(&account_dir.join(&cli.models))?
        .into_iter()
        .filter_map(|directory| {
            let name = directory.file_name()?.to_string_lossy().into_owned();
            Some((directory, name))
        })
        .collect::<Vec<_>>();
    let mut names = candidates
        .iter()
        .map(|(_, name)| name.clone())
        .collect::<BTreeSet<_>>();
    for cache in &cli.model_cache {
        let cache = account_dir.join(cache);
        if !cache.is_dir() {
            continue;
        }
        for model in directories(&cache)? {
            let Some(name) = model
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_prefix("models--furiosa-ai--"))
            else {
                continue;
            };
            if names.contains(name) {
                continue;
            }
            let Ok(main) = fs::read_to_string(model.join("refs/main")) else {
                continue;
            };
            let directory = model.join("snapshots").join(main.trim());
            if directory.join("config.json").is_file() {
                candidates.push((directory, name.to_owned()));
                names.insert(name.to_owned());
            }
        }
    }
    for (directory, name) in candidates {
        let config = directory.join("config.json");
        if !config.is_file() {
            continue;
        }
        let value: Value = serde_json::from_slice(&fs::read(config)?)?;
        let family =
            value["model_type"].as_str().unwrap_or_default().to_owned();
        let mut parameters = BTreeSet::new();
        let mut artifacts = Vec::new();
        for path in directories(&directory)? {
            if path.is_dir()
                && path
                    .file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with("params-"))
            {
                for tensor in directories(&path)? {
                    if Part::of(&tensor) == Part::Parameters {
                        parameters.insert(tensor.canonicalize()?);
                    }
                }
            } else if Part::of(&path) == Part::Parameters {
                parameters.insert(path.canonicalize()?);
            } else if matches!(Part::of(&path), Part::Program | Part::Manifest)
            {
                artifacts.push(path);
            }
        }
        let parameters: Vec<_> = parameters.into_iter().collect();
        let parameter_bytes =
            parameters.iter().try_fold(0u64, |total, p| {
                Ok::<_, io::Error>(total + p.metadata()?.len())
            })?;
        let mut sdk_releases = BTreeSet::new();
        for artifact in &artifacts {
            if Part::of(artifact) != Part::Program {
                continue;
            }
            let output = Command::new("unzip")
                .arg("-p")
                .arg(artifact)
                .arg("manifest.json")
                .output()?;
            if !output.status.success() {
                return Err(io::Error::other(format!(
                    "{}: {}",
                    artifact.display(),
                    String::from_utf8_lossy(&output.stderr)
                )));
            }
            let manifest: Value = serde_json::from_slice(&output.stdout)?;
            if let Some(release) =
                manifest["versions"]["furiosa_llm"]["version"].as_str()
            {
                sdk_releases.insert(release.to_owned());
            }
        }
        let sdk =
            select_sdk(&account_dir.join(&cli.sdks), &name, &sdk_releases)?;
        let architecture = directories(&sdk.join("lib"))?
            .into_iter()
            .map(|entry| {
                entry.join("site-packages/furiosa/models/language/architecture")
            })
            .find(|path| path.is_dir())
            .ok_or_else(|| {
                io::Error::other(format!(
                    "SDK model sources are absent in {}",
                    sdk.display()
                ))
            })?;
        let mut source = Vec::new();
        let module = architecture.join(format!("{family}.py"));
        if module.is_file() {
            source.push(module);
        }
        let package = architecture.join(&family);
        if package.is_dir() {
            source.extend(
                directories(&package)?
                    .into_iter()
                    .filter(|p| p.extension().is_some_and(|e| e == "py")),
            );
        }
        let endpoint = if name.contains("Embedding") {
            "embeddings"
        } else if name.contains("Reranker") {
            "score"
        } else {
            "completions"
        }
        .to_owned();
        models.push(Model {
            name,
            family,
            endpoint,
            directory,
            sdk,
            source,
            parameters,
            artifacts,
            parameter_bytes,
        });
    }
    models.sort_by(|a, b| {
        (a.parameter_bytes, &a.name).cmp(&(b.parameter_bytes, &b.name))
    });
    Ok(models)
}

fn shell_word(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn run(command: &mut Command) -> io::Result<()> {
    let status = command.status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("command exited {status}")))
    }
}

fn remote_catalog(cli: &Cli) -> io::Result<Vec<Model>> {
    let node = cli.remote_node()?;
    let directory = Command::new("ssh")
        .args(["-o", "BatchMode=yes", node, "mktemp -d"])
        .output()?;
    if !directory.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&directory.stderr).into_owned(),
        ));
    }
    let directory = core::str::from_utf8(&directory.stdout)
        .map_err(io::Error::other)?
        .trim_end_matches('\n');
    if !directory.starts_with('/')
        || directory == "/"
        || directory.contains('\n')
    {
        return Err(io::Error::other(
            "the node returned an invalid temporary directory",
        ));
    }
    let remote = format!("{directory}/catalog");
    let catalog = remote_catalog_at(cli, node, &remote);
    let removed = Command::new("ssh")
        .args([
            "-o",
            "BatchMode=yes",
            node,
            &format!(
                "rm -f -- {} && rmdir -- {}",
                shell_word(&remote),
                shell_word(directory)
            ),
        ])
        .status();
    let catalog = catalog?;
    if !removed?.success() {
        return Err(io::Error::other(
            "the temporary catalog directory remains on the node",
        ));
    }
    Ok(catalog)
}

fn remote_catalog_at(
    cli: &Cli,
    node: &str,
    remote: &str,
) -> io::Result<Vec<Model>> {
    let exe = wasm_direct_example_base::current_executable()?;
    run(Command::new("scp").arg(exe).arg(format!("{node}:{remote}")))?;
    let mut words = vec![
        remote.to_owned(),
        "--models".to_owned(),
        cli.models.display().to_string(),
        "--sdks".to_owned(),
        cli.sdks.display().to_string(),
    ];
    for cache in &cli.model_cache {
        words.push("--model-cache".to_owned());
        words.push(cache.display().to_string());
    }
    words.extend(["catalog".to_owned(), "--local".to_owned()]);
    let line = words
        .iter()
        .map(|word| shell_word(word))
        .collect::<Vec<_>>()
        .join(" ");
    let output = Command::new("ssh")
        .args(["-o", "BatchMode=yes", node, &line])
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ));
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn published(models: &[Model]) -> io::Result<Value> {
    let output = Command::new("curl")
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--max-time",
            "60",
            "https://huggingface.co/api/models?author=furiosa-ai&limit=100&full=true",
        ])
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ));
    }
    let mut entries: Vec<Value> = serde_json::from_slice(&output.stdout)?;
    entries.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    Ok(json!(
        entries
            .into_iter()
            .map(|entry| {
                let id = entry["id"].as_str().unwrap_or_default();
                let name = id.strip_prefix("furiosa-ai/").unwrap_or(id);
                let installed: Vec<_> = models
                    .iter()
                    .filter(|model| {
                        model.name == name
                            || model.name.strip_prefix(name).is_some_and(
                                |suffix| suffix.starts_with("-v2026."),
                            )
                    })
                    .map(|model| &model.directory)
                    .collect();
                let files: Vec<_> = entry["siblings"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|file| file["rfilename"].as_str())
                    .collect();
                json!({"model": id, "task": entry["pipeline_tag"],
            "files": files, "installed": installed})
            })
            .collect::<Vec<_>>()
    ))
}

fn literal(source: &str, key: &str) -> Option<String> {
    source.lines().find_map(|line| {
        let line = line.trim();
        let (field, value) = line.split_once('=')?;
        if field.trim() != key {
            return None;
        }
        serde_json::from_str::<String>(value.trim().trim_end_matches(',')).ok()
    })
}

fn services(repository: &Path) -> io::Result<Vec<Service>> {
    let mut services = Vec::new();
    for directory in directories(&repository.join("services/ai-inference"))? {
        if !directory.is_dir() {
            continue;
        }
        let source = fs::read_to_string(directory.join("src/lib.rs"))?;
        let manifest = fs::read_to_string(directory.join("Cargo.toml"))?;
        if let (Some(model), Some(package)) =
            (literal(&source, "name"), literal(&manifest, "name"))
        {
            services.push(Service { model, package });
        }
    }
    Ok(services)
}

fn write(path: &Path, value: &Value) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, serde_json::to_vec_pretty(value)?)
}

fn accepted(result: &Value, endpoint: &str) -> bool {
    let cells = result["comparison"]["cells"].as_array();
    let matching = cells.is_some_and(|cells| {
        !cells.is_empty()
            && cells.iter().all(|cell| {
                let full = |name: &str| {
                    cell[name].as_array().is_some_and(|a| {
                        a.len() == 2
                            && a[0].as_u64().is_some_and(|n| {
                                n > 0 && Some(n) == a[1].as_u64()
                            })
                    })
                };
                full("ids_equal") && full("bits_equal")
            })
    });
    let rows = result["blocks"].as_array().is_some_and(|blocks| {
        ["gateway", "official"].iter().all(|&arm| {
            blocks
                .iter()
                .filter(|block| {
                    block["excluded"] != true && block["arm"] == arm
                })
                .count()
                >= 4
        }) && blocks.iter().filter(|block| block["excluded"] != true).all(
            |block| {
                block.get("error").is_none()
                    && block["rows"].as_array().is_some_and(|rows| {
                        !rows.is_empty()
                            && rows.iter().all(|row| {
                                let bits = row["bits"]
                                    .as_array()
                                    .is_some_and(|a| !a.is_empty());
                                let ids = endpoint != "completions"
                                    || row["ids"]
                                        .as_array()
                                        .is_some_and(|a| !a.is_empty());
                                let success = row["status"]
                                    .as_str()
                                    .is_some_and(|status| {
                                        status.starts_with("HTTP/1.1 2")
                                            || status.starts_with("HTTP/2 2")
                                    });
                                bits && ids
                                    && success
                                    && row.get("error").is_none()
                            })
                    })
            },
        )
    });
    matching
        && rows
        && result["npu_serving"] == true
        && result["comparison"]["parity"] == true
}

fn npu_serving(result: &Value, logs: &Path) -> io::Result<bool> {
    let gateway = result["plan"]["arms"]["gateway"]["command"][0]
        .as_str()
        .ok_or_else(|| {
            io::Error::other("the measurement names its gateway executable")
        })?;
    let directory = Path::new(gateway)
        .parent()
        .and_then(Path::parent)
        .and_then(Path::file_name)
        .ok_or_else(|| {
            io::Error::other("the gateway executable names its run directory")
        })?;
    let blocks = result["blocks"].as_array().ok_or_else(|| {
        io::Error::other("the measurement contains its blocks")
    })?;
    let mut serving = false;
    for block in blocks
        .iter()
        .filter(|block| block["arm"] == "gateway" && block["excluded"] != true)
    {
        let tag = block["tag"].as_str().ok_or_else(|| {
            io::Error::other("the gateway block names its tag")
        })?;
        let text = fs::read_to_string(
            logs.join(directory)
                .join("control")
                .join(format!("{tag}-server.log")),
        )?;
        let phase = text
            .lines()
            .filter_map(|line| {
                line.split_once("Polytime phase ")
                    .and_then(|(_, tail)| tail.split_whitespace().next())
            })
            .next_back();
        let device_calls = block["shapes"].as_array().is_some_and(|shapes| {
            !shapes.is_empty()
                && shapes.iter().all(|shape| {
                    shape["requests"].as_u64().is_some_and(|n| n > 0)
                        && shape["io"]["pe_count"]
                            .as_u64()
                            .is_some_and(|n| n > 0)
                })
        });
        if phase != Some("serving") || !device_calls {
            return Ok(false);
        }
        serving = true;
    }
    Ok(serving)
}

fn partial_measurement(
    logs: &Path,
    previous: &BTreeSet<PathBuf>,
) -> io::Result<Option<Value>> {
    if !logs.is_dir() {
        return Ok(None);
    }
    for directory in directories(logs)?.into_iter().rev() {
        if previous.contains(&directory) || !directory.is_dir() {
            continue;
        }
        let control = directory.join("control");
        let plan = control.join("plan.json");
        if !plan.is_file() {
            continue;
        }
        let plan: Value = serde_json::from_slice(&fs::read(plan)?)?;
        let mut blocks = Vec::new();
        for path in directories(&control)? {
            if path.extension().is_none_or(|extension| extension != "json") {
                continue;
            }
            let block: Value = serde_json::from_slice(&fs::read(path)?)?;
            if block["tag"].is_string() && block["arm"].is_string() {
                blocks.push(block);
            }
        }
        blocks.sort_by_key(|block| {
            block["tag"]
                .as_str()
                .and_then(|tag| tag.split('-').next())
                .and_then(|number| number.parse::<usize>().ok())
        });
        return Ok(Some(
            json!({"plan": plan, "blocks": blocks, "completed": false,
            "logs": directory}),
        ));
    }
    Ok(None)
}

fn execute(cli: &Cli) -> io::Result<bool> {
    let Action::Run(arguments) = &cli.command else {
        unreachable!()
    };
    let Run {
        models: selected,
        toolchain,
        target,
        blocks,
        warmup_blocks,
        requests,
        warmup,
        prompt_length,
        max_tokens,
        concurrency,
        gateway_arguments,
        npu_groups,
        out,
    } = arguments.as_ref();
    let repository = wasm_direct_example_base::repository();
    let work = wasm_direct_example_base::working_directory()?.join(&cli.work);
    fs::create_dir_all(&work)?;
    let catalog = remote_catalog(cli)?;
    let installed_model_count = catalog.len();
    let services = services(&repository)?;
    let models: Vec<_> = catalog
        .into_iter()
        .filter(|m| selected.is_empty() || selected.contains(&m.name))
        .collect();
    if models.is_empty() {
        return Err(io::Error::other(
            "the selection contains zero installed models",
        ));
    }
    for selected in selected {
        if !models.iter().any(|m| &m.name == selected) {
            return Err(io::Error::other(format!(
                "model {selected} is absent from the node"
            )));
        }
    }
    let native = work.join("native");
    run(Command::new("cargo")
        .current_dir(&repository)
        .args([
            "build",
            "--release",
            "--offline",
            "-p",
            "wasm-direct-example-furiosa-npu-driver-rngd",
            "--target-dir",
        ])
        .arg(&native)
        .arg("-j")
        .arg(cli.jobs.to_string()))?;
    let driver =
        native.join("release/wasm-direct-example-furiosa-npu-driver-rngd");
    let guest_target = work.join("guest");
    let mut rows = Vec::new();
    let mut prepared_rows = Vec::new();
    for model in models {
        let target = target.as_deref().unwrap_or(
            if model.parameter_bytes < (1_u64 << 31) {
                "polyasm32-unknown-unknown"
            } else {
                "polyasm64-unknown-unknown"
            },
        );
        let mut row =
            json!({"model": model, "target": target, "completed": false});
        let name = row["model"]["name"].as_str().unwrap().to_owned();
        let service = services
            .iter()
            .find(|s| s.model == format!("furiosa-ai/{name}"));
        let Some(service) = service else {
            row["state"] = json!("requires_model_service");
            rows.push(row);
            write(
                out,
                &json!({"selected_models": selected, "installed_model_count": installed_model_count, "models": rows, "completed": false}),
            )?;
            continue;
        };
        row["package"] = json!(service.package);
        let logs = work.join("logs").join(&name);
        fs::create_dir_all(&logs)?;
        let previous = directories(&logs)?.into_iter().collect::<BTreeSet<_>>();
        let result = (|| {
            run(Command::new("rustup")
                .current_dir(&repository)
                .env("AI_INFERENCE_CHECKPOINT", &model.directory)
                .args([
                    "run",
                    toolchain,
                    "cargo",
                    "build",
                    "--offline",
                    "-p",
                    &service.package,
                    "--target",
                    target,
                    "--target-dir",
                ])
                .arg(&guest_target)
                .args([
                    "--profile",
                    "nostd",
                    "--no-default-features",
                    "--features",
                    &format!("{}/export", service.package),
                    "--config",
                    &format!(
                        "target.{target}.rustflags=[\"-Zcodegen-backend=llvm\"]"
                    ),
                    "-Zbuild-std=core,alloc",
                    "-j",
                ])
                .arg(cli.jobs.to_string()))?;
            let guest = guest_target
                .join(target)
                .join("nostd")
                .join(format!("{}.poly", service.package.replace('-', "_")));
            let result_path = if npu_groups.is_empty() {
                work.join(&name).join("result.json")
            } else {
                work.join(&name)
                    .join(format!("batch-{}", std::process::id()))
                    .join("result.json")
            };
            fs::create_dir_all(result_path.parent().unwrap())?;
            let mut experiment = Command::new(&driver);
            experiment
                .current_dir(&repository)
                .arg("--repository")
                .arg(&repository)
                .arg("--work-dir")
                .arg(work.join(&name).join("driver"))
                .arg("--target-dir")
                .arg(work.join(&name).join("native"))
                .arg("--jobs")
                .arg(cli.jobs.to_string())
                .args([
                    "experiment",
                    "--goal",
                    "3",
                    "--node",
                    cli.remote_node()?,
                    "--model",
                ])
                .arg(&model.directory)
                .arg("--sdk")
                .arg(&model.sdk)
                .arg("--guest")
                .arg(guest)
                .arg("--endpoint")
                .arg(&model.endpoint)
                .arg("--gateway-target")
                .arg(work.join("gateway"))
                .arg("--blocks")
                .arg(blocks.to_string())
                .arg("--warmup-blocks")
                .arg(warmup_blocks.to_string())
                .arg("--requests")
                .arg(requests.to_string())
                .arg("--warmup")
                .arg(warmup.to_string())
                .arg("--prompt-length")
                .arg(prompt_length)
                .arg("--max-tokens")
                .arg(max_tokens)
                .arg("--concurrency")
                .arg(concurrency)
                .arg("--keep")
                .arg(&logs)
                .arg("--out")
                .arg(&result_path);
            for argument in gateway_arguments {
                experiment.arg(format!("--gateway-argument={argument}"));
            }
            if !npu_groups.is_empty() {
                let prepared = result_path.with_file_name("prepared.json");
                let group = &npu_groups[prepared_rows.len() % npu_groups.len()];
                experiment
                    .arg("--prepare")
                    .arg(&prepared)
                    .arg("--available")
                    .arg(group)
                    .arg("--vm-memory")
                    .arg(
                        (model.parameter_bytes.div_ceil(1 << 30) * 2 + 16)
                            .to_string(),
                    );
                run(&mut experiment)?;
                return Ok(json!({"prepared": prepared}));
            }
            run(&mut experiment)?;
            let mut result: Value =
                serde_json::from_slice(&fs::read(result_path)?)?;
            result["npu_serving"] = json!(npu_serving(&result, &logs)?);
            Ok::<_, io::Error>(result)
        })();
        match result {
            Ok(result) if result["prepared"].is_string() => {
                row["state"] = json!("prepared");
                row["prepared"] = result["prepared"].clone();
                prepared_rows.push(rows.len());
            }
            Ok(result) => {
                row["completed"] = json!(accepted(&result, &model.endpoint));
                row["state"] = json!(if row["completed"] == true {
                    "equal_or_better"
                } else {
                    "requires_equal_or_better"
                });
                row["measurement"] = result;
            }
            Err(error) => {
                row["state"] = json!("execution_stopped");
                row["message"] = json!(error.to_string());
                if let Some(measurement) =
                    partial_measurement(&logs, &previous)?
                {
                    row["measurement"] = measurement;
                }
            }
        }
        rows.push(row);
        write(
            out,
            &json!({"selected_models": selected, "installed_model_count": installed_model_count, "models": rows, "completed": false}),
        )?;
    }
    if !npu_groups.is_empty() {
        for indices in prepared_rows.chunks(npu_groups.len()) {
            let mut command = Command::new(&driver);
            command.current_dir(&repository).arg("batch");
            for &index in indices {
                command
                    .arg("--prepared")
                    .arg(rows[index]["prepared"].as_str().unwrap());
            }
            let batch = run(&mut command);
            for &index in indices {
                let row = &mut rows[index];
                let name = row["model"]["name"].as_str().unwrap();
                let logs = work.join("logs").join(name);
                let result = (|| {
                    let prepared: Value = serde_json::from_slice(&fs::read(
                        row["prepared"].as_str().unwrap(),
                    )?)?;
                    let result_path = Path::new(
                        prepared["out"].as_str().ok_or_else(|| {
                            io::Error::other(
                                "the prepared entry names its result",
                            )
                        })?,
                    );
                    let mut result: Value =
                        serde_json::from_slice(&fs::read(result_path)?)?;
                    result["npu_serving"] = json!(npu_serving(&result, &logs)?);
                    Ok::<_, io::Error>(result)
                })();
                match result {
                    Ok(result) => {
                        row["completed"] = json!(accepted(
                            &result,
                            row["model"]["endpoint"].as_str().unwrap()
                        ));
                        row["state"] = json!(if row["completed"] == true {
                            "equal_or_better"
                        } else {
                            "requires_equal_or_better"
                        });
                        row["measurement"] = result;
                    }
                    Err(error) => {
                        row["state"] = json!("execution_stopped");
                        row["message"] =
                            json!(batch.as_ref().err().map_or_else(
                                || error.to_string(),
                                ToString::to_string
                            ));
                    }
                }
            }
            write(
                out,
                &json!({"selected_models": selected, "installed_model_count": installed_model_count, "models": rows, "completed": false}),
            )?;
        }
    }
    let complete = rows.iter().all(|row| row["completed"] == true);
    write(
        out,
        &json!({"selected_models": selected, "installed_model_count": installed_model_count, "models": rows, "completed": complete}),
    )?;
    Ok(complete)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    #[cfg(feature = "tracing")]
    ::wasm_direct_core::edma::EDMABuilder::observe(
        cli.runtime.edma.openark.clone(),
    );
    let result = match &cli.command {
        Action::Catalog {
            local,
            hugging_face,
            out,
        } => (|| {
            let models = if *local {
                catalog(&cli)?
            } else {
                remote_catalog(&cli)?
            };
            let value = if *hugging_face {
                json!({"published": published(&models)?, "installed": models})
            } else {
                serde_json::to_value(models)?
            };
            if let Some(path) = out {
                write(path, &value)?;
            } else {
                ::wasm_direct_core::tracing::info!(
                    "{}",
                    serde_json::to_string_pretty(&value)?
                );
            }
            Ok(true)
        })(),
        Action::Run(_) => execute(&cli),
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(2),
        Err(error) => {
            ::wasm_direct_core::tracing::error!("{error}");
            ExitCode::FAILURE
        }
    }
}

/// A file of a model directory.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Part {
    Parameters,
    Program,
    Manifest,
    Other,
}

impl Part {
    /// The part `path` holds.
    fn of(path: &Path) -> Self {
        match path.extension().and_then(|extension| extension.to_str()) {
            Some("safetensors") => Self::Parameters,
            Some("fxb") => Self::Program,
            _ if path
                .file_name()
                .is_some_and(|name| name == "artifact.json") =>
            {
                Self::Manifest
            }
            _ => Self::Other,
        }
    }
}
