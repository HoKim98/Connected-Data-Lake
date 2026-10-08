//! One experiment on RNGD cards: the arm a goal names and the official arm
//! serve the same requests on the same leased cards, one after the other,
//! and their answers compare bit for bit.
//!
//! | Goal | Arm | Serve |
//! |---|---|---|
//! | 1 | `own-driver` | the official serve and artifact over the own module |
//! | 2 | `own-fxb` | the official serve over the FXB the own compiler wrote (`--fxb`) |
//! | 3 | `gateway` | `wasm-direct gateway` serving the PolyASM guest (`--guest`), the own module beside it |
//!
//! The official arm is the vendor module, the official serve and the
//! official artifact. Every arm answers the same streamed `/v1/completions`
//! requests over prompt token ids; the answer of a request is its token ids
//! and the IEEE-754 bits of each step's log-probability.
//!
//! The cards are numbered in PCI order on the node (`0000:9d` is 0).
//! `--available` names the numbers the run may take (every card by default),
//! `--npus` how many it leases (every available one by default).
//!
//! Three roles carry one run. `local` (this machine) builds the modules, the
//! gateway and the runner, ships them to `--node` and starts the node role
//! there; `node` takes the node's hardware lock, leases the cards through
//! polylogy in VFIO mode, stages the gateway's fs root and boots one VM over
//! the cards; `guest` runs inside that VM over the node's root (9p): per arm
//! it loads the arm's module, starts the arm's server, warms it, sends the
//! requests and stops it, then writes `control/results.json`.

use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use serde_json::{Value, json};

use crate::{
    Layout, Outcome, Refusal, copy_file, make_directory, run, tolerate,
    write_file,
};

/// The port every arm's server listens on inside the VM.
const PORT: u16 = 8000;
/// The node's hardware lock: a directory whose `owner` file names its holder.
const LOCK: &str = "/mnt/build/npu-hw.lock";
const OWNER: &str = "npu-runner";
/// RNGD PCI identity.
const VENDOR: &str = "0x1ed2";
const DEVICE: &str = "0x0001";
/// The gateway's cargo features.
const GATEWAY_FEATURES: &str = "npu,bench-http,runtime-jit";

#[derive(Copy, Clone, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Role {
    Local,
    Node,
    Guest,
}

/// One experiment's arguments.
#[derive(Clone, Debug, clap::Args)]
pub struct Experiment {
    /// NPUs the run leases; every available one by default.
    #[arg(long)]
    pub npus: Option<usize>,
    /// Card numbers the run may take, comma separated; every card of the node
    /// by default.
    #[arg(long, value_delimiter = ',')]
    pub available: Vec<usize>,
    /// Goal: 1 own driver, 2 own compiler (FXB), 3 gateway offload.
    #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u8).range(1..=3))]
    pub goal: u8,
    /// The NPU node (an ssh host).
    #[arg(long, default_value = "furiosa-npu-sandbox")]
    pub node: String,
    /// The reference model directory on the node (`config.json`,
    /// `artifact.json`).
    #[arg(long)]
    pub model: PathBuf,
    /// The PolyASM guest image the gateway serves (goal 3), on this machine.
    #[arg(long)]
    pub guest: Option<PathBuf>,
    /// The FXB the own compiler wrote (goal 2), on the node.
    #[arg(long)]
    pub fxb: Option<PathBuf>,
    /// The vendor SDK environment on the node.
    #[arg(long, default_value = "/mnt/build/venvs/furiosa-llm-2026.3.0")]
    pub sdk: PathBuf,
    /// The vendor module source on this machine.
    #[arg(
        long,
        default_value = "/mnt/build/polytime-npu-work/official-rngd-7.0-src"
    )]
    pub official_source: PathBuf,
    /// The VM kernel (`vmlinuz-*`) and its 9p modules (`modules/`), on the
    /// node.
    #[arg(long, default_value = "/mnt/build/toolchains/rngd-linux7-vm")]
    pub kernel_inputs: PathBuf,
    /// The polylogy runtime (`wasm-direct-npu`) and control
    /// (`polylogy_control.poly`), on the node.
    #[arg(long, default_value = "/mnt/build/polydoom")]
    pub polylogy: PathBuf,
    /// The wasm-direct-fs root the gateway's root links, on the node.
    #[arg(long, default_value = "/mnt/build/fs-origins-node/fs")]
    pub fs_root: PathBuf,
    /// The directory the fs root's `models/` mirrors, on the node.
    #[arg(long, default_value = "/mnt/build/models")]
    pub models_root: PathBuf,
    /// The wasm-direct-fs works image, on this machine.
    #[arg(
        long,
        default_value = "/mnt/build/discover/target-fs/polyasm32-unknown-unknown/release/wasm_direct_fs.poly"
    )]
    pub fs_works: PathBuf,
    /// The gateway's cargo target directory, on this machine.
    #[arg(long, default_value = "/mnt/build/npu-runner/gateway-target")]
    pub gateway_target: PathBuf,
    /// Prompt token ids, comma separated; a window of `--prompt-length` ids
    /// per request by default.
    #[arg(long, value_delimiter = ',')]
    pub prompt: Vec<u64>,
    #[arg(long, default_value_t = 128)]
    pub prompt_length: usize,
    /// Tokens each request generates.
    #[arg(long, default_value_t = 16)]
    pub max_tokens: u64,
    /// Measured requests per arm.
    #[arg(long, default_value_t = 2)]
    pub requests: usize,
    /// VM memory in GiB (at most four fifths of the node's available memory
    /// when the VM boots) and processors.
    #[arg(long, default_value_t = 48)]
    pub vm_memory: u64,
    #[arg(long, default_value_t = 64)]
    pub vm_cpus: usize,
    /// Seconds an arm's server is given to load and warm.
    #[arg(long, default_value_t = 2400)]
    pub load_seconds: u64,
    /// One word the gateway arm's command line carries after its own
    /// options, repeatable, such as `--polytime-mode=jit`.
    #[arg(
        long = "gateway-argument",
        value_name = "ARGUMENT",
        allow_hyphen_values = true
    )]
    pub gateway_arguments: Vec<String>,
    /// Seconds one request is given to answer.
    #[arg(long, default_value_t = 900)]
    pub request_seconds: u64,
    /// Seconds the VM is given before it is stopped.
    #[arg(long, default_value_t = 10800)]
    pub vm_seconds: u64,
    /// The results file on this machine.
    #[arg(long, default_value = "npu-experiment.json")]
    pub out: PathBuf,
    /// The directory the node's VM console and server logs land in, one
    /// subdirectory per run, on this machine.
    #[arg(long, default_value = "/mnt/build/npu-runner/kept")]
    pub keep: PathBuf,
    #[arg(long, value_enum, default_value_t = Role::Local, hide = true)]
    pub role: Role,
    /// The run directory on the node.
    #[arg(long, hide = true)]
    pub run: Option<PathBuf>,
}

impl Experiment {
    /// The node-role arguments: every option the node and guest read.
    fn forwarded(&self, run_directory: &Path) -> Vec<String> {
        let mut out = vec![
            "experiment".to_owned(),
            "--role".to_owned(),
            "node".to_owned(),
            "--run".to_owned(),
            run_directory.display().to_string(),
            "--goal".to_owned(),
            self.goal.to_string(),
        ];
        let mut put = |name: &str, value: String| {
            out.push(format!("--{name}"));
            out.push(value);
        };
        if let Some(npus) = self.npus {
            put("npus", npus.to_string());
        }
        if !self.available.is_empty() {
            put(
                "available",
                self.available
                    .iter()
                    .map(usize::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            );
        }
        put("model", self.model.display().to_string());
        if let Some(fxb) = &self.fxb {
            put("fxb", fxb.display().to_string());
        }
        if !self.prompt.is_empty() {
            put(
                "prompt",
                self.prompt
                    .iter()
                    .map(u64::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            );
        }
        for (name, value) in [
            ("sdk", &self.sdk),
            ("kernel-inputs", &self.kernel_inputs),
            ("polylogy", &self.polylogy),
            ("fs-root", &self.fs_root),
            ("models-root", &self.models_root),
        ] {
            put(name, value.display().to_string());
        }
        put("prompt-length", self.prompt_length.to_string());
        put("max-tokens", self.max_tokens.to_string());
        put("requests", self.requests.to_string());
        put("vm-memory", self.vm_memory.to_string());
        put("vm-cpus", self.vm_cpus.to_string());
        put("load-seconds", self.load_seconds.to_string());
        put("request-seconds", self.request_seconds.to_string());
        put("vm-seconds", self.vm_seconds.to_string());
        for argument in &self.gateway_arguments {
            out.push(format!("--gateway-argument={argument}"));
        }
        out
    }
}

/// Runs the role the arguments name.
pub fn experiment(layout: &Layout, arguments: &Experiment) -> Outcome<()> {
    match arguments.role {
        Role::Local => local(layout, arguments),
        Role::Node => node(arguments),
        Role::Guest => guest(arguments).inspect_err(|refused| {
            if let Some(run_directory) = &arguments.run {
                let _ = write_file(
                    &run_directory.join("control/guest-refusal.txt"),
                    &format!("{refused}\n"),
                );
            }
        }),
    }
}

fn refusal(
    context: impl std::fmt::Display,
    source: impl std::fmt::Display,
) -> Refusal {
    Refusal::new(format!("{context}: {source}"))
}

fn read_json(path: &Path) -> Outcome<Value> {
    let text = std::fs::read_to_string(path)
        .map_err(|source| refusal(path.display(), source))?;
    serde_json::from_str(&text)
        .map_err(|source| refusal(path.display(), source))
}

fn write_json(path: &Path, value: &Value) -> Outcome<()> {
    write_file(path, &format!("{value}\n"))
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|&value| value.to_owned()).collect()
}

// ------------------------------------------------------------------ local

fn local(layout: &Layout, arguments: &Experiment) -> Outcome<()> {
    let ssh = |command: &str| {
        run(
            Path::new("ssh"),
            &[arguments.node.clone(), command.to_owned()],
            None,
            &[],
        )
    };
    let scp = |from: &Path, to: &str| {
        run(
            Path::new("scp"),
            &[
                from.display().to_string(),
                format!("{}:{to}", arguments.node),
            ],
            None,
            &[],
        )
    };
    // The own module and the vendor module, each built for the VM kernel.
    crate::build(layout)?;
    let official = layout.work.join("official");
    if official.exists() {
        std::fs::remove_dir_all(&official)
            .map_err(|source| refusal(official.display(), source))?;
    }
    run(
        Path::new("cp"),
        &[
            "-a".to_owned(),
            arguments.official_source.display().to_string(),
            official.display().to_string(),
        ],
        None,
        &[],
    )?;
    run(
        Path::new("make"),
        &[
            "-C".to_owned(),
            layout.mirror().display().to_string(),
            format!("M={}", official.join("src").display()),
            "CC=gcc-13".to_owned(),
            "-j16".to_owned(),
            "modules".to_owned(),
        ],
        None,
        &[],
    )?;
    let runner = std::fs::read_link("/proc/self/exe")
        .map_err(|source| refusal("runner executable", source))?;
    let remote = PathBuf::from(format!(
        "/mnt/build/npu-runner/run-{}",
        std::process::id()
    ));
    let at = |name: &str| remote.join(name).display().to_string();
    ssh(&format!("mkdir -p {} {}", at("gateway"), at("control")))?;
    scp(&runner, &at("runner"))?;
    scp(&layout.object(), &at("own.ko"))?;
    scp(&official.join("src/furiosa_rngd.ko"), &at("official.ko"))?;
    if arguments.goal == 3 {
        let guest = arguments.guest.as_ref().ok_or_else(|| {
            Refusal::new("goal 3 serves the image --guest names")
        })?;
        run(
            Path::new("cargo"),
            &[
                "build".to_owned(),
                "--release".to_owned(),
                "-p".to_owned(),
                "wasm-direct".to_owned(),
                "--no-default-features".to_owned(),
                "--features".to_owned(),
                GATEWAY_FEATURES.to_owned(),
                "--target-dir".to_owned(),
                arguments.gateway_target.display().to_string(),
            ],
            Some(&layout.repository),
            &[],
        )?;
        scp(
            &arguments.gateway_target.join("release/wasm-direct"),
            &at("gateway/wasm-direct"),
        )?;
        scp(&layout.object(), &at("gateway/furiosa_rngd.ko"))?;
        scp(guest, &at("guest.poly"))?;
        scp(&arguments.fs_works, &at("wasm_direct_fs.poly"))?;
    }
    let mut line = format!("sudo -n {}", at("runner"));
    for word in arguments.forwarded(&remote) {
        line.push(' ');
        line.push_str(&shell_word(&word));
    }
    let (finished, _) =
        tolerate(Path::new("ssh"), &[arguments.node.clone(), line], None, &[])?;
    let fetched = tolerate(
        Path::new("scp"),
        &[
            format!("{}:{}", arguments.node, at("control/results.json")),
            arguments.out.display().to_string(),
        ],
        None,
        &[],
    );
    let kept = arguments.keep.join(
        remote
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default(),
    );
    make_directory(&kept)?;
    let _ = tolerate(
        Path::new("scp"),
        &[
            "-r".to_owned(),
            format!("{}:{}", arguments.node, at("control")),
            format!("{}:{}", arguments.node, at("vm.log")),
            kept.display().to_string(),
        ],
        None,
        &[],
    );
    println!("node logs: {}", kept.display());
    let _ = tolerate(
        Path::new("ssh"),
        &[
            arguments.node.clone(),
            format!("sudo -n rm -rf -- {}", remote.display()),
        ],
        None,
        &[],
    );
    if !finished || !fetched.is_ok_and(|(copied, _)| copied) {
        return Err(Refusal::new(format!(
            "the node role ended without results; {}",
            remote.display()
        )));
    }
    let results = read_json(&arguments.out)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&results["comparison"])
            .unwrap_or_default()
    );
    Ok(())
}

fn shell_word(word: &str) -> String {
    if word
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"-_./:,=".contains(&byte))
    {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

// ------------------------------------------------------------------- node

/// The RNGD functions of this machine in PCI order.
fn functions() -> Outcome<Vec<String>> {
    let mut found = Vec::new();
    let entries = std::fs::read_dir("/sys/bus/pci/devices")
        .map_err(|source| refusal("/sys/bus/pci/devices", source))?;
    for entry in entries.flatten() {
        let path = entry.path();
        let read = |name: &str| {
            std::fs::read_to_string(path.join(name))
                .unwrap_or_default()
                .trim()
                .to_owned()
        };
        if read("vendor") == VENDOR && read("device") == DEVICE {
            found.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    found.sort();
    Ok(found)
}

fn polylogy(arguments: &Experiment, call: &Value) -> Outcome<Value> {
    let mut child = Command::new(arguments.polylogy.join("wasm-direct-npu"))
        .args(["run", "--namespace", "polylogy", "--name", "control"])
        .arg(arguments.polylogy.join("polylogy_control.poly"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|source| refusal("polylogy", source))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(call.to_string().as_bytes());
    }
    let output = child
        .wait_with_output()
        .map_err(|source| refusal("polylogy", source))?;
    let text = String::from_utf8_lossy(&output.stdout);
    let reply: Value = text
        .lines()
        .rev()
        .find_map(|line| serde_json::from_str(line).ok())
        .ok_or_else(|| Refusal::new(format!("polylogy answered {text}")))?;
    reply
        .get("ok")
        .cloned()
        .ok_or_else(|| Refusal::new(format!("polylogy: {reply}")))
}

fn lock() -> Outcome<()> {
    loop {
        if std::fs::create_dir(LOCK).is_ok() {
            return write_file(
                &Path::new(LOCK).join("owner"),
                &format!("{OWNER}\n"),
            );
        }
        let owner = std::fs::read_to_string(Path::new(LOCK).join("owner"))
            .unwrap_or_default();
        if owner.trim() == OWNER {
            return Ok(());
        }
        println!("hardware lock held by {}", owner.trim());
        std::thread::sleep(Duration::from_secs(10));
    }
}

fn unlock() {
    if std::fs::read_to_string(Path::new(LOCK).join("owner"))
        .is_ok_and(|owner| owner.trim() == OWNER)
    {
        let _ = std::fs::remove_dir_all(LOCK);
    }
}

fn node(arguments: &Experiment) -> Outcome<()> {
    let run_directory = arguments
        .run
        .clone()
        .ok_or_else(|| Refusal::new("the node role names its --run"))?;
    let control = run_directory.join("control");
    let all = functions()?;
    let available: Vec<usize> = if arguments.available.is_empty() {
        (0..all.len()).collect()
    } else {
        arguments.available.clone()
    };
    if let Some(&number) = available.iter().find(|&&number| number >= all.len())
    {
        return Err(Refusal::new(format!(
            "card {number}: the node carries {} RNGD cards",
            all.len()
        )));
    }
    let npus = arguments.npus.unwrap_or(available.len());
    if npus == 0 || npus > available.len() {
        return Err(Refusal::new(format!(
            "--npus {npus} over {} available cards",
            available.len()
        )));
    }
    let exclude = (0..all.len())
        .filter(|number| !available.contains(number))
        .map(|number| all[number].clone())
        .collect::<Vec<_>>();
    let mut plan = plan(arguments, &run_directory)?;
    lock()?;
    let outcome = (|| {
        let class = serde_json::to_value(
            polytime_machine_npu::runtime::claim::rngd_class(None),
        )
        .map_err(|source| refusal("RNGD class", source))?;
        let name = class["name"].clone();
        let report = polylogy(
            arguments,
            &json!({"op": "acquire", "class": class, "holder": OWNER,
            "pid": std::process::id(), "demand": {"class": name, "request": npus, "limit": npus,
            "mode": "vfio", "exclude": exclude}}),
        )?;
        let lease = report["lease"]["id"].clone();
        let booted = (|| {
            let mut devices = report["lease"]["devices"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            devices.sort_by_key(|device| device["ordinal"].as_u64());
            let cards = devices
                .iter()
                .filter_map(|device| device["bdf"].as_str().map(str::to_owned))
                .collect::<Vec<_>>();
            plan["cards"] = json!(cards);
            if arguments.goal == 3 {
                plan["gateway"] = stage_root(arguments, &run_directory)?;
            }
            write_json(&control.join("plan.json"), &plan)?;
            boot(arguments, &run_directory, &cards)
        })();
        let _ = polylogy(arguments, &json!({"op": "release", "lease": lease}));
        booted
    })();
    unlock();
    outcome
}

/// The prompts, arms and server commands the guest role reads.
fn plan(arguments: &Experiment, run_directory: &Path) -> Outcome<Value> {
    let config = read_json(&arguments.model.join("config.json"))?;
    let artifact = read_json(&arguments.model.join("artifact.json"))
        .unwrap_or(Value::Null);
    let mut devices = Vec::<String>::new();
    for pipeline in artifact["model"]["pipelines"]
        .as_array()
        .into_iter()
        .flatten()
    {
        for value in pipeline["devices"]
            .as_object()
            .into_iter()
            .flat_map(|map| map.values())
        {
            for device in value.as_str().unwrap_or_default().split(',') {
                if !device.is_empty()
                    && !devices.iter().any(|held| held == device)
                {
                    devices.push(device.to_owned());
                }
            }
        }
    }
    let served = arguments
        .model
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let vocabulary = config["vocab_size"].as_u64().unwrap_or(32000).min(32000);
    let prompts = (0..arguments.requests + 8)
        .map(|ordinal| {
            if !arguments.prompt.is_empty() {
                return json!(arguments.prompt);
            }
            let span = vocabulary.saturating_sub(1000).max(1);
            json!(
                (0..arguments.prompt_length as u64)
                    .map(|index| 1000
                        + (index * 7919 + ordinal as u64 * 104_729) % span)
                    .collect::<Vec<_>>()
            )
        })
        .collect::<Vec<_>>();
    let sdk = arguments.sdk.display().to_string();
    // The vendor serve is an external Python program whose interface is its
    // environment; the gateway takes its directories as arguments.
    let vendor = json!([
        "XDG_CACHE_HOME=/tmp/cache",
        "HOME=/tmp/home",
        "HF_HOME=/tmp/hf",
        "HF_HUB_OFFLINE=1",
        "TRANSFORMERS_OFFLINE=1",
        "PYTHONDONTWRITEBYTECODE=1"
    ]);
    let official = |extra: &[String]| -> Value {
        let mut serve = vec![
            format!("{sdk}/bin/furiosa-llm"),
            "serve".to_owned(),
            arguments.model.display().to_string(),
            "--served-model-name".to_owned(),
            served.clone(),
            "--host".to_owned(),
            "0.0.0.0".to_owned(),
            "--port".to_owned(),
            PORT.to_string(),
            "--devices".to_owned(),
            devices.join(","),
            "-dp".to_owned(),
            "1".to_owned(),
            "--no-enable-jit-compilation".to_owned(),
        ];
        serve.extend_from_slice(extra);
        json!(serve)
    };
    let parallel = &artifact["model"]["parallel_config"];
    let at = |name: &str| run_directory.join(name).display().to_string();
    let ours = match arguments.goal {
        1 => {
            json!({"name": "own-driver", "module": at("own.ko"), "environment": vendor, "command": official(&[])})
        }
        2 => {
            let fxb = arguments.fxb.as_ref().ok_or_else(|| {
                Refusal::new("goal 2 serves the FXB --fxb names")
            })?;
            json!({"name": "own-fxb", "module": at("official.ko"), "environment": vendor, "command": official(&[
                "--fxb".to_owned(), fxb.display().to_string(),
                "-tp".to_owned(), parallel["tensor_parallel_size"].as_u64().unwrap_or(1).to_string(),
                "-pp".to_owned(), parallel["pipeline_parallel_size"].as_u64().unwrap_or(1).to_string()])})
        }
        _ => {
            let mut command = json!([
                at("gateway/wasm-direct"),
                "--fs-cache-home",
                "/tmp/cache",
                "--fs-home",
                "/tmp/home",
                "gateway",
                "--fs-root",
                at("fs"),
                "--deployments",
                "deployments",
                "--watcher-dir",
                "/tmp/watch",
                "--addr",
                format!("0.0.0.0:{PORT}"),
                "--max-local-threads",
                "1"
            ]);
            if let Some(words) = command.as_array_mut() {
                words.extend(
                    arguments
                        .gateway_arguments
                        .iter()
                        .map(|argument| json!(argument)),
                );
            }
            json!({"name": "gateway", "module": null, "command": command})
        }
    };
    // The arm under study runs first; the official arm follows on the cards
    // that arm handed back.
    Ok(
        json!({"served": served, "goal": arguments.goal, "prompts": prompts, "requests": arguments.requests,
        "request_seconds": arguments.request_seconds,
        "max_tokens": arguments.max_tokens, "load_seconds": arguments.load_seconds,
        "arms": [ours, {"name": "official", "module": at("official.ko"), "environment": vendor, "command": official(&[])}]}),
    )
}

/// One wasm-direct-fs work over `root`; its JSON answer.
fn fs_call(
    run_directory: &Path,
    root: &Path,
    name: &str,
    mut request: Value,
) -> Value {
    request["root"] = json!(root.display().to_string());
    let child = Command::new(run_directory.join("gateway/wasm-direct"))
        .args(["run", "--namespace", "wasm-direct-fs", "--name", name])
        .arg(run_directory.join("wasm_direct_fs.poly"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let Ok(mut child) = child else {
        return json!({"error": "wasm-direct-fs"});
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(request.to_string().as_bytes());
    }
    let Ok(output) = child.wait_with_output() else {
        return json!({"error": "wasm-direct-fs"});
    };
    String::from_utf8_lossy(&output.stdout).lines().rev().find(|line| line.starts_with('{'))
        .and_then(|line| serde_json::from_str(line).ok())
        .unwrap_or_else(|| json!({"error": String::from_utf8_lossy(&output.stderr).into_owned()}))
}

fn clear_fs(run_directory: &Path, root: &Path, name: &str) {
    let listed =
        fs_call(run_directory, root, "list", json!({"directory": name}));
    for entry in listed["ok"].as_array().into_iter().flatten() {
        let leaf = entry["name"]
            .as_str()
            .unwrap_or_default()
            .rsplit('/')
            .next()
            .unwrap_or_default();
        let path = format!("{name}/{leaf}");
        if entry["directory"].as_bool().unwrap_or(false) {
            clear_fs(run_directory, root, &path);
            continue;
        }
        let meta =
            fs_call(run_directory, root, "metadata", json!({"name": path}));
        if let Some(object) = meta["ok"].get("object") {
            fs_call(
                run_directory,
                root,
                "remove",
                json!({"name": path, "expected": object}),
            );
        }
    }
}

/// The gateway's run root: the fs root's objects linked and its rows
/// copied without deployment records or recorded requests, the guest
/// imported under `guests/`, one deployment record named as the served
/// model.
fn stage_root(arguments: &Experiment, run_directory: &Path) -> Outcome<Value> {
    let root = run_directory.join("fs");
    make_directory(&root)?;
    run(
        Path::new("cp"),
        &[
            "-al".to_owned(),
            arguments.fs_root.join("objects").display().to_string(),
            root.join("objects").display().to_string(),
        ],
        None,
        &[],
    )?;
    run(
        Path::new("cp"),
        &[
            "-a".to_owned(),
            arguments.fs_root.join("table").display().to_string(),
            root.join("table").display().to_string(),
        ],
        None,
        &[],
    )?;
    make_directory(&root.join("stats"))?;
    for directory in ["deployments", "requests"] {
        clear_fs(run_directory, &root, directory);
    }
    let relative = arguments
        .model
        .strip_prefix(&arguments.models_root)
        .map_err(|_| {
            Refusal::new(format!(
                "{} lies outside {}",
                arguments.model.display(),
                arguments.models_root.display()
            ))
        })?;
    let base = format!("models/{}", relative.display());
    let mut files = serde_json::Map::new();
    files.insert("values".to_owned(), json!(format!("{base}/values")));
    for (key, name) in [
        ("tokenizer", "tokenizer.json"),
        ("tokenizer_config", "tokenizer_config.json"),
        ("template", "chat_template.jinja"),
        ("config", "config.json"),
        ("generation", "generation_config.json"),
    ] {
        let path = format!("{base}/{name}");
        if fs_call(run_directory, &root, "metadata", json!({"name": path}))
            .get("ok")
            .is_some()
        {
            files.insert(key.to_owned(), json!(path));
        }
    }
    for (key, name) in [
        ("unicode", "UnicodeData.txt"),
        ("exclusions", "CompositionExclusions.txt"),
    ] {
        files.insert(key.to_owned(), json!(format!("unicode/15.0.0/{name}")));
    }
    let module = "guests/guest.poly";
    let imported = fs_call(
        run_directory,
        &root,
        "import",
        json!({"source": run_directory.join("guest.poly").display().to_string(), "name": module}),
    );
    let capacity = (arguments.prompt_length as u64 + arguments.max_tokens)
        .div_ceil(64)
        * 64;
    let served = arguments
        .model
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let record = json!({"module": module, "files": files, "capacity": capacity, "replay": 8,
        "placement": {"mode": "auto"}, "reference": arguments.model.display().to_string()});
    let put = fs_call(
        run_directory,
        &root,
        "put",
        json!({"name": format!("deployments/{served}"), "text": record.to_string()}),
    );
    Ok(json!({"import": imported, "deployment": record, "put": put}))
}

/// Boots the VM over the leased cards; the guest role runs inside it.
fn boot(
    arguments: &Experiment,
    run_directory: &Path,
    cards: &[String],
) -> Outcome<()> {
    let init_root = run_directory.join("init");
    for directory in [
        "bin",
        "modules",
        "proc",
        "sys",
        "dev",
        "tmp",
        "run",
        "hostroot",
        "control",
        "lib/firmware",
    ] {
        make_directory(&init_root.join(directory))?;
    }
    copy_file(
        Path::new("/usr/bin/busybox"),
        &init_root.join("bin/busybox"),
    )?;
    crate::vm::set_executable(&init_root.join("bin/busybox"))?;
    for applet in ["sh", "mount", "insmod", "mkdir", "ip", "chroot", "poweroff"]
    {
        let link = init_root.join("bin").join(applet);
        let _ = std::os::unix::fs::symlink("busybox", &link);
    }
    for module in ["netfs", "9pnet", "9pnet_virtio", "9p"] {
        copy_file(
            &arguments.kernel_inputs.join(format!("modules/{module}.ko")),
            &init_root.join(format!("modules/{module}.ko")),
        )?;
    }
    let run_text = run_directory.display().to_string();
    let model = shell_word(&arguments.model.display().to_string());
    let fs_mount = if arguments.goal == 3 {
        format!(
            "mount -t 9p -o trans=virtio,version=9p2000.L,cache=mmap,msize=262144 fsroot /hostroot{run_text}/fs\n"
        )
    } else {
        String::new()
    };
    let init = format!(
        "#!/bin/sh\nset -eu\nexport PATH=/bin\nmount -t proc proc /proc\nmount -t sysfs sysfs /sys\n\
        mount -t devtmpfs devtmpfs /dev\nfor module in netfs 9pnet 9pnet_virtio 9p; do insmod /modules/$module.ko; done\n\
        mount -t 9p -o trans=virtio,version=9p2000.L,cache=mmap,msize=262144 hostroot /hostroot\n\
        mount -t 9p -o trans=virtio,version=9p2000.L,cache=none,msize=262144 control /control\n\
        mount --bind /hostroot/lib/firmware /lib/firmware\n{fs_mount}\
        mount -t tmpfs -o size=16G tmpfs /tmp\nmount -t tmpfs -o size=1G tmpfs /run\n\
        mkdir -p /tmp/home /tmp/cache /tmp/hf /tmp/watch /dev/shm\nmount -t tmpfs -o size=2G tmpfs /dev/shm\n\
        for dir in proc sys dev tmp run; do mount --bind /$dir /hostroot/$dir; done\n\
        mount --bind /control /hostroot{run_text}/control\nip link set lo up\n\
        if chroot /hostroot {run_text}/runner experiment --role guest --run {run_text} --model {model}; then echo complete >/control/guest-complete; \
        else echo failed >/control/guest-failed; fi\npoweroff -f\n"
    );
    write_file(&init_root.join("init"), &init)?;
    crate::vm::set_executable(&init_root.join("init"))?;
    let archive = run_directory.join("initramfs.cpio");
    let packed = crate::vm::pack(&init_root)?;
    std::fs::write(&archive, packed)
        .map_err(|source| refusal(archive.display(), source))?;
    let kernel = std::fs::read_dir(&arguments.kernel_inputs)
        .map_err(|source| refusal(arguments.kernel_inputs.display(), source))?
        .flatten()
        .map(|entry| entry.path())
        .find(|path| {
            path.file_name().is_some_and(|name| {
                name.to_string_lossy().starts_with("vmlinuz-")
            })
        })
        .ok_or_else(|| {
            Refusal::new(format!(
                "{}: no vmlinuz-*",
                arguments.kernel_inputs.display()
            ))
        })?;
    let control = run_directory.join("control");
    let mut qemu = strings(&[
        "qemu-system-x86_64",
        "-machine",
        "q35,accel=kvm,kernel-irqchip=split",
        "-cpu",
        "host",
    ]);
    // The node runs other VMs as well: the VM takes at most four fifths of
    // the memory available as it boots.
    let available = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|text| {
            text.lines()
                .find(|line| line.starts_with("MemAvailable:"))
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|kib| kib.parse::<u64>().ok())
        })
        .map_or(u64::MAX, |kib| kib / (1 << 20) * 4 / 5);
    let memory = arguments.vm_memory.min(available);
    println!(
        "vm memory {memory} GiB ({} GiB asked, {available} GiB at most)",
        arguments.vm_memory
    );
    qemu.extend([
        "-m".to_owned(),
        format!("{memory}G"),
        "-smp".to_owned(),
        arguments.vm_cpus.to_string(),
    ]);
    qemu.extend(strings(&["-nographic", "-no-reboot", "-kernel"]));
    qemu.push(kernel.display().to_string());
    qemu.extend(["-initrd".to_owned(), archive.display().to_string(), "-append".to_owned(),
        "console=ttyS0 panic=-1 rdinit=/init".to_owned(), "-virtfs".to_owned(),
        "local,path=/,mount_tag=hostroot,security_model=none,readonly=on,multidevs=remap,id=hostroot".to_owned(),
        "-virtfs".to_owned(), format!("local,path={},mount_tag=control,security_model=none,id=control", control.display())]);
    if arguments.goal == 3 {
        qemu.extend([
            "-virtfs".to_owned(),
            format!(
                "local,path={},mount_tag=fsroot,security_model=none,id=fsroot",
                run_directory.join("fs").display()
            ),
        ]);
    }
    qemu.extend(strings(&[
        "-netdev",
        "user,id=net0",
        "-device",
        "virtio-net-pci,netdev=net0",
    ]));
    for (index, card) in cards.iter().enumerate() {
        qemu.extend(["-device".to_owned(), format!("pcie-root-port,id=card-port-{index},chassis={},slot={},port={},pref64-reserve=128G",
            index + 1, index + 1, index + 1), "-device".to_owned(), format!("vfio-pci,host={card},bus=card-port-{index}")]);
    }
    // The VM runs on the processors of the cards' NUMA node.
    let nodes = cards
        .iter()
        .filter_map(|card| {
            std::fs::read_to_string(format!(
                "/sys/bus/pci/devices/{card}/numa_node"
            ))
            .ok()
        })
        .map(|text| text.trim().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    let mut program = PathBuf::from("qemu-system-x86_64");
    let only = nodes
        .iter()
        .next()
        .filter(|node| nodes.len() == 1 && !node.starts_with('-'));
    if let Some(only) = only
        && let Ok(list) = std::fs::read_to_string(format!(
            "/sys/devices/system/node/node{only}/cpulist"
        ))
    {
        program = PathBuf::from("taskset");
        qemu.insert(0, list.trim().to_owned());
        qemu.insert(0, "-c".to_owned());
    } else {
        qemu.remove(0);
    }
    qemu.insert(0, program.display().to_string());
    qemu.insert(0, arguments.vm_seconds.to_string());
    let program = PathBuf::from("timeout");
    let log = std::fs::File::create(run_directory.join("vm.log"))
        .map_err(|source| refusal("vm.log", source))?;
    let error = log
        .try_clone()
        .map_err(|source| refusal("vm.log", source))?;
    let status = Command::new(&program)
        .args(&qemu)
        .stdin(Stdio::null())
        .stdout(log)
        .stderr(error)
        .status()
        .map_err(|source| refusal(program.display(), source))?;
    println!("vm ended: {status}");
    if !control.join("guest-complete").exists() {
        return Err(Refusal::new(format!(
            "the guest role ended unfinished; {}",
            run_directory.join("vm.log").display()
        )));
    }
    Ok(())
}

// ------------------------------------------------------------------ guest

/// Management SQE/CQE exchange through the module's ioctl `0xc0f84e02`.
fn admin(
    node: &std::fs::File,
    command: u32,
    payload: &[u32],
) -> Option<(u32, Vec<u32>)> {
    use std::os::fd::AsRawFd;
    let mut words = [0u32; 62];
    words[0] = command;
    words[1] = payload.len() as u32;
    words[2..2 + payload.len()].copy_from_slice(payload);
    // SAFETY: a 248-byte argument the ioctl reads and writes in place.
    let status = unsafe {
        libc::ioctl(node.as_raw_fd(), 0xc0f8_4e02, words.as_mut_ptr())
    };
    if status < 0 {
        return None;
    }
    let count = (words[32] as usize).min(29);
    Some((words[31], words[33..33 + count].to_vec()))
}

/// PE groups an earlier VM left owned (owner word ≠ -1 in the management
/// kernel's per-PE state) go back with management command 103.
fn release_owners() -> Vec<String> {
    const IMAGE: u64 = 0xffff_ffc0_1000_0000;
    let mut lines = Vec::new();
    let Ok(entries) = std::fs::read_dir("/dev/rngd") else {
        return lines;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.ends_with("mgmt") {
            continue;
        }
        let Ok(node) = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(entry.path())
        else {
            continue;
        };
        let Some((_, data)) = admin(&node, 113, &[]) else {
            continue;
        };
        let release = data
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .take_while(|&byte| byte != 0)
            .map(char::from)
            .collect::<String>();
        let state = if release.starts_with("2026.2.2") {
            0x83_8178
        } else if release.starts_with("2026.3.0") {
            0x83_70d0
        } else {
            lines.push(format!("{name}: release {release}"));
            continue;
        };
        let owners = || {
            (0..8u64)
                .map(|pe| {
                    let address = IMAGE + state + 0x30 * pe + 12;
                    admin(&node, 100, &[address as u32, (address >> 32) as u32])
                        .and_then(|(_, data)| data.first().copied())
                })
                .collect::<Vec<_>>()
        };
        let before = owners();
        let owned = before
            .iter()
            .enumerate()
            .filter(|(_, word)| word.is_some_and(|word| word != u32::MAX))
            .fold(0u32, |mask, (pe, _)| mask | 1 << pe);
        if owned != 0 {
            let reply = admin(&node, 103, &[owned]);
            lines.push(format!("{name}: release {release} owners {before:x?} deinit {owned:#x} {reply:?} -> {:x?}", owners()));
        }
    }
    lines
}

fn rngd_functions() -> Vec<PathBuf> {
    functions()
        .unwrap_or_default()
        .into_iter()
        .map(|name| Path::new("/sys/bus/pci/devices").join(name))
        .collect()
}

/// One streamed completion: token ids and the bits of each step's
/// log-probability.
fn ask(
    served: &str,
    prompt: &Value,
    max_tokens: u64,
    seconds: u64,
) -> Outcome<Value> {
    let body = json!({"model": served, "prompt": prompt, "max_tokens": max_tokens, "temperature": 0,
        "ignore_eos": true, "stream": true, "return_token_ids": true, "logprobs": 1}).to_string();
    let started = Instant::now();
    let mut stream = TcpStream::connect(("127.0.0.1", PORT))
        .map_err(|source| refusal("server", source))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(seconds)))
        .map_err(|source| refusal("server", source))?;
    write!(stream, "POST /v1/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\
        Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).map_err(|source| refusal("request", source))?;
    let (mut ids, mut bits) = (Vec::new(), Vec::new());
    let (status, body) = response(stream)?;
    for line in body.lines() {
        let Some(payload) = line.strip_prefix("data:").map(str::trim) else {
            continue;
        };
        if payload == "[DONE]" {
            break;
        }
        let Ok(chunk) = serde_json::from_str::<Value>(payload) else {
            continue;
        };
        for choice in chunk["choices"].as_array().into_iter().flatten() {
            let logprobs = choice["logprobs"]["token_logprobs"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            for (index, id) in choice["token_ids"]
                .as_array()
                .into_iter()
                .flatten()
                .enumerate()
            {
                ids.push(id.clone());
                let value = logprobs
                    .get(index)
                    .and_then(Value::as_f64)
                    .unwrap_or(f64::NAN);
                bits.push(format!("{:016x}", value.to_bits()));
            }
        }
    }
    let mut answer = json!({"status": status, "ids": ids, "logprob_bits": bits,
        "milliseconds": started.elapsed().as_secs_f64() * 1e3});
    if answer["ids"].as_array().is_none_or(Vec::is_empty) {
        answer["body"] = json!(body.chars().take(2000).collect::<String>());
    }
    Ok(answer)
}

/// An HTTP/1.1 answer read to its end: the status line and the body, a
/// chunked body joined from its chunks. A streamed answer ends at its
/// `data: [DONE]` event, whether or not the server closes the connection.
fn response(stream: TcpStream) -> Outcome<(String, String)> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let read_line = |reader: &mut BufReader<TcpStream>, line: &mut String| {
        line.clear();
        reader
            .read_line(line)
            .map_err(|source| refusal("answer", source))
    };
    read_line(&mut reader, &mut line)?;
    let status = line.trim().to_owned();
    let (mut chunked, mut length) = (false, None);
    loop {
        if read_line(&mut reader, &mut line)? == 0 || line.trim().is_empty() {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("transfer-encoding:") && lower.contains("chunked")
        {
            chunked = true;
        }
        if let Some(value) = lower.strip_prefix("content-length:") {
            length = value.trim().parse::<usize>().ok();
        }
    }
    let done =
        |body: &[u8]| body.windows(12).any(|window| window == b"data: [DONE]");
    let mut body = Vec::new();
    if chunked {
        loop {
            if read_line(&mut reader, &mut line)? == 0 {
                break;
            }
            let size = usize::from_str_radix(
                line.trim().split(';').next().unwrap_or("0"),
                16,
            )
            .unwrap_or(0);
            if size == 0 {
                break;
            }
            let mut chunk = vec![0u8; size + 2];
            reader
                .read_exact(&mut chunk)
                .map_err(|source| refusal("answer chunk", source))?;
            body.extend_from_slice(&chunk[..size]);
            if done(&body) {
                break;
            }
        }
    } else if let Some(length) = length {
        body.resize(length, 0);
        reader
            .read_exact(&mut body)
            .map_err(|source| refusal("answer", source))?;
    } else {
        while read_line(&mut reader, &mut line)? > 0 {
            body.extend_from_slice(line.as_bytes());
            if done(&body) {
                break;
            }
        }
    }
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

fn ready_official(server: &mut Child, deadline: Instant) -> Outcome<()> {
    while Instant::now() < deadline {
        if let Ok(Some(status)) = server.try_wait() {
            return Err(Refusal::new(format!("server exited: {status}")));
        }
        if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", PORT)) {
            let _ = write!(
                stream,
                "GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
            );
            let mut answer = String::new();
            let _ = stream.read_to_string(&mut answer);
            if answer.starts_with("HTTP/1.1 200") {
                return Ok(());
            }
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    Err(Refusal::new("server startup"))
}

/// Warm-up requests until the gateway's deployment leaves its warm-up: its
/// phase record serves or keeps the CPU bodies.
fn ready_gateway(
    server: &mut Child,
    log: &Path,
    plan: &Value,
    deadline: Instant,
) -> Outcome<Vec<Value>> {
    let mut sent = Vec::new();
    let phase = |text: &str| {
        text.lines().rev().find_map(|line| {
            line.strip_prefix("Polytime phase")
                .and_then(|rest| rest.split_whitespace().next())
                .map(str::to_owned)
        })
    };
    while Instant::now() < deadline {
        if let Ok(Some(status)) = server.try_wait() {
            return Err(Refusal::new(format!(
                "gateway exited during its warm-up: {status}"
            )));
        }
        let text = std::fs::read_to_string(log).unwrap_or_default();
        let current = phase(&text);
        if matches!(current.as_deref(), Some("serving" | "cpu")) {
            break;
        }
        if sent.len() >= 2 && !text.contains("Polytime candidate") {
            break;
        }
        if matches!(
            current.as_deref(),
            Some("planning" | "deploying" | "admitting")
        ) {
            std::thread::sleep(Duration::from_secs(2));
            continue;
        }
        let prompts = plan["prompts"].as_array().cloned().unwrap_or_default();
        // The warm-up walks every prompt, the measured ones first: the
        // observation sees the shapes the measured requests take.
        let prompt = &prompts[sent.len() % prompts.len().max(1)];
        match ask(
            plan["served"].as_str().unwrap_or_default(),
            prompt,
            plan["max_tokens"].as_u64().unwrap_or(16),
            plan["request_seconds"].as_u64().unwrap_or(900),
        ) {
            Ok(answer) => sent.push(answer),
            Err(error) => {
                sent.push(json!({"error": error.to_string()}));
                std::thread::sleep(Duration::from_secs(1));
            }
        }
    }
    Ok(sent)
}

fn guest(arguments: &Experiment) -> Outcome<()> {
    let run_directory = arguments
        .run
        .clone()
        .ok_or_else(|| Refusal::new("the guest role names its --run"))?;
    let control = run_directory.join("control");
    let plan = read_json(&control.join("plan.json"))?;
    let mut answers = BTreeMap::<String, Value>::new();
    for arm in plan["arms"].as_array().cloned().unwrap_or_default() {
        let name = arm["name"].as_str().unwrap_or_default().to_owned();
        let mut record = json!({});
        for function in rngd_functions() {
            let _ = std::fs::write(function.join("reset"), "1");
        }
        if let Some(module) = arm["module"].as_str() {
            if let Err(refused) = run(
                Path::new("/usr/sbin/insmod"),
                &[module.to_owned()],
                None,
                &[],
            ) {
                eprintln!("npu-runner: {name}: {refused}");
                record["error"] = json!(refused.to_string());
                answers.insert(name, record);
                continue;
            }
            record["owners"] = json!(release_owners());
        }
        let command = arm["command"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .filter_map(|word| word.as_str().map(str::to_owned))
            .collect::<Vec<_>>();
        let log = control.join(format!("{name}-server.log"));
        let file = std::fs::File::create(&log)
            .map_err(|source| refusal(log.display(), source))?;
        let error = file
            .try_clone()
            .map_err(|source| refusal(log.display(), source))?;
        let environment = arm["environment"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter_map(|pair| pair.split_once('='))
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect::<Vec<_>>();
        let mut server = Command::new(&command[0])
            .args(&command[1..])
            .stdout(file)
            .stderr(error)
            .envs(environment)
            .spawn()
            .map_err(|source| refusal(&command[0], source))?;
        eprintln!("npu-runner: {name} starts: {}", command.join(" "));
        let deadline = Instant::now()
            + Duration::from_secs(
                plan["load_seconds"].as_u64().unwrap_or(2400),
            );
        let outcome = (|| {
            if name == "gateway" {
                record["warmup"] =
                    json!(ready_gateway(&mut server, &log, &plan, deadline)?);
            } else {
                ready_official(&mut server, deadline)?;
            }
            eprintln!("npu-runner: {name} serves");
            let prompts =
                plan["prompts"].as_array().cloned().unwrap_or_default();
            let mut rows = Vec::new();
            for (ordinal, prompt) in prompts
                .iter()
                .take(plan["requests"].as_u64().unwrap_or(1) as usize)
                .enumerate()
            {
                let answer = ask(
                    plan["served"].as_str().unwrap_or_default(),
                    prompt,
                    plan["max_tokens"].as_u64().unwrap_or(16),
                    plan["request_seconds"].as_u64().unwrap_or(900),
                )?;
                eprintln!(
                    "npu-runner: {name} request {ordinal} answered {} tokens in {:.0} ms",
                    answer["ids"].as_array().map_or(0, Vec::len),
                    answer["milliseconds"].as_f64().unwrap_or(0.0)
                );
                rows.push(answer);
            }
            Ok::<_, Refusal>(rows)
        })();
        let _ = server.kill();
        let _ = server.wait();
        let dmesg = Command::new("/usr/bin/dmesg")
            .output()
            .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
            .unwrap_or_default();
        write_file(&control.join(format!("{name}-dmesg.txt")), &dmesg)?;
        let _ = Command::new("/usr/bin/dmesg").arg("-C").status();
        // Every arm hands the cards back without a module: the gateway's
        // lease loads the own module itself.
        if Path::new("/sys/module/furiosa_rngd").exists() {
            let _ =
                Command::new("/usr/sbin/rmmod").arg("furiosa_rngd").status();
        }
        match outcome {
            Ok(rows) => record["answers"] = json!(rows),
            Err(error) => {
                eprintln!("npu-runner: {name}: {error}");
                record["error"] = json!(error.to_string())
            }
        }
        answers.insert(name, record);
    }
    let ours = plan["arms"][0]["name"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let side = |name: &str| answers.get(name).cloned().unwrap_or(Value::Null);
    let comparison = compare(&side("official"), &side(&ours));
    write_json(
        &control.join("results.json"),
        &json!({"plan": plan, "arms": answers, "comparison": comparison}),
    )
}

/// Request by request: whether the arm's ids and log-probability bits equal
/// the official ones, and the first step where they part.
fn compare(official: &Value, ours: &Value) -> Value {
    let rows =
        |side: &Value| side["answers"].as_array().cloned().unwrap_or_default();
    let (official, ours) = (rows(official), rows(ours));
    let requests = official.iter().zip(&ours).map(|(left, right)| {
        let list = |side: &Value, key: &str| side[key].as_array().cloned().unwrap_or_default();
        let (left_ids, right_ids) = (list(left, "ids"), list(right, "ids"));
        let (left_bits, right_bits) = (list(left, "logprob_bits"), list(right, "logprob_bits"));
        let steps = left_ids.len().min(right_ids.len());
        let parted = (0..steps).find(|&step| left_ids[step] != right_ids[step] || left_bits.get(step) != right_bits.get(step));
        json!({"steps": steps, "identical": parted.is_none() && left_ids.len() == right_ids.len(),
            "first_parted_step": parted,
            "equal_ids": (0..steps).filter(|&step| left_ids[step] == right_ids[step]).count(),
            "equal_logprob_bits": (0..steps).filter(|&step| left_bits.get(step) == right_bits.get(step)).count()})
    }).collect::<Vec<_>>();
    json!({"identical": !requests.is_empty() && requests.iter().all(|row| row["identical"] == json!(true)),
        "requests": requests})
}
