//! One experiment on RNGD cards: the arm a goal names and the official arm
//! serve the same requests on the same leased cards in alternating blocks,
//! and their numbers and answers compare.
//!
//! | Goal | Arm          | Serve                                                                                 |
//! | ---- | ------------ | ------------------------------------------------------------------------------------- |
//! | 1    | `own-driver` | the official serve and artifact over the own module                                   |
//! | 2    | `polytime`   | `wasm-direct gateway` serving the guest's device stages, PE time per stage            |
//! | 3    | `gateway`    | `wasm-direct gateway` serving the PolyASM guest (`--guest`), the own module beside it |
//! | 4    | `run`        | `wasm-direct run` of one work (`--work`) of the PolyASM guest over the leased cards   |
//!
//! Goal 4 runs a work in place of serving requests: the `--setup` works run
//! once each first (a table the cases read lands in the VM's store), then
//! per case (`--input`, the work's standard input) it runs the work
//! `--warmup` times, their numbers
//! left out (the first run's warm-up profile ranks the candidates the later
//! runs bind), then `--requests` measured times, each in the run directory
//! that holds the `--run-file` files, and keeps each run's exit status,
//! wall time and standard output. It runs zero official arm.
//!
//! The official arm is the vendor module, the official serve and the
//! official artifact: the model directory's `artifact.json`, or its FXB built
//! for the serve release of `--sdk` (`--fxb` names another). The artifact's
//! chip count is the card count the run leases; `--npus` names another.
//!
//! Blocks alternate the two arms in ABBA order (`--blocks`), after
//! `--warmup-blocks` blocks of the arm under study and the official arm in
//! turn whose numbers stay out of the comparison: they take the first use of
//! the VM, the host, the cards and each arm's serve caches, and the own
//! module of the first one hands every PE group an earlier VM left owned
//! back to the firmware (management command 103), a group the vendor
//! module answers with -16. A block resets
//! the cards, loads the arm's module, starts the arm's server and waits for
//! its answer; then per shape (`--prompt-length` by `--max-tokens`) it sends
//! `--warmup` requests whose numbers stay out and `--requests` measured
//! requests at each `--concurrency`; then it stops the server and unloads
//! the module. A request takes the API `--endpoint` names: a streamed
//! `/v1/completions` request over prompt token ids answers its token ids,
//! the IEEE-754 bits of each step's log-probability, its time to the first
//! token and its mean inter-token time; an `/v1/embeddings` or `/v1/score`
//! request answers the bits of its values. Every request answers its
//! end-to-end time.
//!
//! Every block restarts the serve, so each block's level is one sample. Per
//! shape and concurrency the comparison holds the ratio of the arms' block
//! geometric means with its 95% interval (Welch t on their logarithms) for
//! the end-to-end, first-token and inter-token times, and at a concurrency
//! above one for the block throughput; beside each stands the requests' own
//! interval (Welch t on the request logarithms, each mean's variance at least
//! its Bartlett lag-5 estimate). `parity` reads true when every block
//! end-to-end interval at concurrency one and every throughput interval
//! reads equal or better.
//!
//! The cards are numbered in the PCI order polylogy surveys on the node.
//! `--available` names the numbers the run takes from (every card by
//! default).
//!
//! Three roles carry one run. `local` (this machine) builds the modules, the
//! gateway and the runner, ships them to `--node` and starts the node role
//! there; `node` takes the hardware lock of its card set, leases the cards
//! through polylogy in VFIO mode, stages the gateway's fs root and boots one
//! VM over the cards; `guest` runs inside that VM over the node's root (9p):
//! it runs every block, then writes `control/results.json`.

use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Mutex,
    time::{Duration, Instant},
};

use serde_json::{Value, json};

use crate::{
    Fault, Layout, Outcome,
    consts::{
        experiment::{
            CARD_RUN, CLASS, CLASS_FILE, FS_WORKS_BACKEND, FS_WORKS_LANE,
            FS_WORKS_TARGET, GATEWAY_BASE_GIB, GATEWAY_FEATURES, LAGS,
            LEASE_TTL_MS, LOCAL_LOG_ROOT, NORMAL_95, OWNER, POLL_SECONDS,
            POLYLOGY, PORT, SERVING, TICK_NS, VM_BASE_GIB, VM_HOST_RESERVE_GIB,
        },
        kbuild::MODULE,
    },
    copy_file, make_directory, run, tolerate, write_file,
};

/// The goal an experiment measures.
#[derive(Copy, Clone, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Goal {
    /// The own driver under the official serve and artifact.
    #[value(name = "1")]
    Driver,
    /// polytime's device stages of the PolyASM guest on the own driver,
    /// each stage's PE time beside the official EDF tasks' PE time.
    #[value(name = "2")]
    Compiler,
    /// The gateway offloading the PolyASM guest, the own driver beside it.
    #[value(name = "3")]
    Gateway,
    /// One work of the PolyASM guest under `wasm-direct run` over the leased
    /// cards, the own driver beside it.
    #[value(name = "4")]
    Run,
}

impl Goal {
    /// The number the command line names the goal by.
    fn number(self) -> u8 {
        match self {
            Self::Driver => 1,
            Self::Compiler => 2,
            Self::Gateway => 3,
            Self::Run => 4,
        }
    }

    /// Whether the arm under study is the gateway binary over the guest.
    fn serves_guest(self) -> bool {
        self != Self::Driver
    }

    /// Whether the arm under study serves the guest's HTTP requests.
    fn serves_requests(self) -> bool {
        matches!(self, Self::Compiler | Self::Gateway)
    }
}

/// The API the measured requests take.
#[derive(Copy, Clone, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Endpoint {
    /// Streamed generation over prompt token ids, `/v1/completions`.
    Completions,
    /// One embedding per prompt of token ids, `/v1/embeddings`.
    Embeddings,
    /// One score per query and document pair, `/v1/score`.
    Score,
}

impl Endpoint {
    /// The name the command line and the plan carry.
    fn name(self) -> &'static str {
        match self {
            Self::Completions => "completions",
            Self::Embeddings => "embeddings",
            Self::Score => "score",
        }
    }

    /// The endpoint a plan's `endpoint` text names.
    fn of(text: &str) -> Option<Self> {
        <Self as clap::ValueEnum>::from_str(text, false).ok()
    }
}

/// The role one runner process plays in an experiment.
#[derive(Copy, Clone, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Role {
    Local,
    Node,
    Guest,
}

/// One experiment's arguments.
#[derive(Clone, Debug, clap::Args)]
pub struct Experiment {
    /// Stages this experiment on the node and writes its batch entry here.
    #[arg(long)]
    pub prepare: Option<PathBuf>,
    /// NPUs the run leases; the official artifact's chip count by default.
    #[arg(long)]
    pub npus: Option<usize>,
    /// Card numbers the run takes from, comma separated; every card of the
    /// node by default.
    #[arg(long, value_delimiter = ',')]
    pub available: Vec<usize>,
    /// Goal: 1 own driver, 2 polytime device stages, 3 gateway offload.
    #[arg(long, value_enum, default_value = "3")]
    pub goal: Goal,
    /// The accelerator class polylogy keeps on file for the cards.
    #[arg(long, default_value = CLASS)]
    pub class: String,
    /// The class description on the node that the lease writes to
    /// polylogy's state when polylogy keeps no class of `--class`.
    #[arg(long, env = "RNGD_CLASS_FILE", default_value = CLASS_FILE)]
    pub class_file: PathBuf,
    /// The NPU node (an ssh host).
    #[arg(long, env = "RNGD_NODE", default_value = "")]
    pub node: String,
    /// The common hardware lock path used by all runners on the node.
    #[arg(long, env = "RNGD_HARDWARE_LOCK")]
    pub hardware_lock: Option<PathBuf>,
    /// The reference model directory on the node (`config.json`, and
    /// `artifact.json` or an FXB), for goals 1 to 3.
    #[arg(long)]
    pub model: Option<PathBuf>,
    /// The FXB the official serve loads, on the node; by default the model
    /// directory's newest FXB built for the serve release of `--sdk`.
    #[arg(long)]
    pub fxb: Option<PathBuf>,
    /// The PolyASM guest image the gateway serves (goals 2 and 3) or runs
    /// (goal 4), on this machine.
    #[arg(long)]
    pub guest: Option<PathBuf>,
    /// The work goal 4 runs, as `NAMESPACE/NAME`.
    #[arg(long, value_name = "NAMESPACE/NAME")]
    pub work: Option<String>,
    /// One case of goal 4, repeatable: the text every run of the case
    /// reads on its standard input.
    #[arg(long, allow_hyphen_values = true)]
    pub input: Vec<String>,
    /// A work goal 4 runs once before its cases, repeatable, as
    /// `NAMESPACE/NAME=INPUT`: each reads INPUT on its standard input, in
    /// the order given, and the cases read the store those runs leave.
    #[arg(
        long,
        value_name = "NAMESPACE/NAME=INPUT",
        allow_hyphen_values = true
    )]
    pub setup: Vec<String>,
    /// One file the runs of goal 4 read, repeatable, on this machine: it
    /// lands in the run directory every run works in.
    #[arg(long = "run-file", value_name = "PATH")]
    pub run_files: Vec<PathBuf>,
    /// The vendor SDK environment on the node.
    #[arg(long, env = "RNGD_SDK", default_value = "furiosa-llm")]
    pub sdk: PathBuf,
    /// The directory the vendor serve reads the Harmony vocabulary from
    /// (`TIKTOKEN_RS_CACHE_DIR`), on the node.
    #[arg(
        long,
        env = "TIKTOKEN_RS_CACHE_DIR",
        default_value = "tiktoken-rs-cache"
    )]
    pub vocabulary_cache: PathBuf,
    /// The vendor module source on this machine.
    #[arg(long, env = "RNGD_OFFICIAL_SOURCE", default_value = "official-rngd")]
    pub official_source: PathBuf,
    /// The VM kernel (`vmlinuz-*`) and its 9p modules (`modules/`), on the
    /// node.
    #[arg(long, env = "RNGD_KERNEL_INPUTS", default_value = "rngd-vm")]
    pub kernel_inputs: PathBuf,
    /// The BusyBox executable on the node.
    #[arg(long, env = "RNGD_NODE_BUSYBOX")]
    pub node_busybox: Option<PathBuf>,
    /// The polylogy runtime (`wasm-direct-npu`) and control
    /// (`polylogy_control.poly`), on the node.
    #[arg(long, env = "RNGD_POLYLOGY_DIR", default_value = POLYLOGY)]
    pub polylogy: PathBuf,
    /// The wasm-direct-fs root the gateway's root links, on the node.
    #[arg(long, env = "RNGD_FS_ROOT", default_value = "fs-origins/fs")]
    pub fs_root: PathBuf,
    /// The directory the fs root's `models/` mirrors, on the node.
    #[arg(long, env = "RNGD_MODELS_ROOT", default_value = "models")]
    pub models_root: PathBuf,
    /// The wasm-direct-fs works image, on this machine; by default the
    /// runner builds it on the current PolyASM lane (`FS_WORKS_LANE` for
    /// `FS_WORKS_TARGET`) under `--gateway-target`, the image format the
    /// gateway it builds reads.
    #[arg(long)]
    pub fs_works: Option<PathBuf>,
    /// The gateway's cargo target directory, on this machine.
    #[arg(
        long,
        env = "RNGD_GATEWAY_TARGET",
        default_value = "target/rngd-gateway"
    )]
    pub gateway_target: PathBuf,
    /// The API the requests take: streamed generation, embeddings or
    /// scores.
    #[arg(long, value_enum, default_value_t = Endpoint::Completions)]
    pub endpoint: Endpoint,
    /// Prompt token ids, comma separated, for every request; a window of
    /// `--prompt-length` ids per request by default.
    #[arg(long, value_delimiter = ',')]
    pub prompt: Vec<u64>,
    /// Prompt lengths in tokens, comma separated: each request takes a
    /// window of ids of its own.
    #[arg(long, value_delimiter = ',', default_value = "128")]
    pub prompt_length: Vec<u64>,
    /// Tokens each request generates, comma separated.
    #[arg(long, value_delimiter = ',', default_value = "16")]
    pub max_tokens: Vec<u64>,
    /// Requests in flight at once, comma separated; a concurrency above one
    /// also measures the block throughput.
    #[arg(long, value_delimiter = ',', default_value = "1")]
    pub concurrency: Vec<u64>,
    /// Measured requests per shape, concurrency and block; a concurrency
    /// above one takes at least twice its own count. Goal 4: measured runs
    /// per case.
    #[arg(long, default_value_t = 2)]
    pub requests: u64,
    /// Requests per worker, shape, concurrency and block whose numbers stay
    /// out. Goal 4: warm-up runs per case.
    #[arg(long, default_value_t = 1)]
    pub warmup: u64,
    /// Blocks per run: the arm under study and the official arm alternate
    /// in ABBA order.
    #[arg(long, default_value_t = 2)]
    pub blocks: usize,
    /// Blocks ahead of the ABBA blocks, the arm under study and the
    /// official arm in turn, their numbers left out: they take the first use
    /// of the VM, the host, the cards and each arm's serve caches.
    #[arg(long, default_value_t = 1)]
    pub warmup_blocks: usize,
    /// VM memory in GiB, at most the node's available memory less the host
    /// reserve when the VM boots; by default the bytes the run holds resident
    /// (the model directory, and the guest image of goals 2 and 3) over a
    /// base for the serve itself.
    #[arg(long)]
    pub vm_memory: Option<u64>,
    /// Seconds the node role waits, ahead of its lease, for the node's
    /// available memory less the host reserve to hold the VM memory the run
    /// asks for.
    #[arg(long, default_value_t = 0)]
    pub vm_memory_seconds: u64,
    /// VM processors; by default the leased cards' share of the CPUs of
    /// their NUMA node, the node's cards splitting those CPUs evenly, so the
    /// VMs of the node's cards run side by side on disjoint counts.
    #[arg(long)]
    pub vm_cpus: Option<usize>,
    /// Host NUMA node of the VM's processors and memory; by default the
    /// node the leased cards share. A node apart from the cards' holds the
    /// memory of a VM beside one whose memory fills the cards' node.
    #[arg(long)]
    pub vm_numa: Option<u32>,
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
    /// A shell command each block runs inside the VM beside its measured
    /// requests, such as a `bpftrace` or `strace -p "$SERVER_PID"` probe:
    /// it starts once the arm serves, takes the server's process id in
    /// `SERVER_PID`, and stops with an interrupt when the requests end; its
    /// output lands in `control/<block>-probe.txt`.
    #[arg(long, allow_hyphen_values = true)]
    pub block_probe: Option<String>,
    /// Writes each block's server log into the VM's memory while the server
    /// runs, and into `control/<block>-server.log` once it ends: the server
    /// log lines leave the 9p share of `control/` during the measured
    /// requests.
    #[arg(long)]
    pub local_server_log: bool,
    /// Serves the arm under study in one block and holds it serving in
    /// place of the measured requests: the node's `127.0.0.1:PORT` forwards
    /// to the server inside the VM, and this machine's `PORT` reaches it
    /// through the runner's ssh session, until `control/release` appears in
    /// the node's run directory or the VM's time ends.
    #[arg(long, value_name = "PORT")]
    pub hold: Option<u16>,
    /// One module parameter the own module's load carries in goal 1,
    /// repeatable, as `NAME=VALUE`, such as `pe_idle=1` for the PE worker
    /// that rests while zero requests stand outstanding.
    #[arg(long = "own-parameter", value_name = "NAME=VALUE")]
    pub own_parameters: Vec<String>,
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
    #[arg(long, env = "RNGD_KEEP_DIR", default_value = "target/rngd-kept")]
    pub keep: PathBuf,
    /// The node directory each run's files land in, one subdirectory per
    /// run.
    #[arg(long, env = "RNGD_REMOTE_DIR", default_value = "npu-runner")]
    pub remote: PathBuf,
    #[arg(long, value_enum, default_value_t = Role::Local, hide = true)]
    pub role: Role,
    /// The run directory on the node.
    #[arg(long, hide = true)]
    pub run: Option<PathBuf>,
}

impl Experiment {
    fn hardware_lock(&self) -> Outcome<&Path> {
        self.hardware_lock.as_deref().ok_or_else(|| {
            Fault::new("the run needs --hardware-lock or RNGD_HARDWARE_LOCK")
        })
    }

    /// The model directory goals 1 to 3 serve.
    fn model(&self) -> Outcome<&Path> {
        self.model.as_deref().ok_or_else(|| {
            Fault::new("goals 1 to 3 serve the model --model names")
        })
    }

    /// The gateway root this experiment's goal-2 and goal-3 arms stage.
    fn staging(&self) -> Outcome<Staging<'_>> {
        Ok(Staging {
            fs_root: &self.fs_root,
            model: self.model()?,
            models_root: &self.models_root,
            capacity: capacity(&self.prompt_length, &self.max_tokens),
        })
    }

    /// The node-role arguments: every option the node and guest read.
    fn forwarded(
        &self,
        run_directory: &Path,
        account_dir: &Path,
        hardware_lock: &Path,
    ) -> Vec<String> {
        let mut out = vec![
            "experiment".to_owned(),
            "--role".to_owned(),
            "node".to_owned(),
            "--run".to_owned(),
            run_directory.display().to_string(),
            "--goal".to_owned(),
            self.goal.number().to_string(),
        ];
        let mut put = |name: &str, value: String| {
            out.push(format!("--{name}"));
            out.push(value);
        };
        put("hardware-lock", hardware_lock.display().to_string());
        if let Some(npus) = self.npus {
            put("npus", npus.to_string());
        }
        if !self.available.is_empty() {
            put("available", joined(&self.available));
        }
        if let Some(model) = &self.model {
            put("model", account_dir.join(model).display().to_string());
        }
        if let Some(work) = &self.work {
            put("work", work.clone());
        }
        if let Some(fxb) = &self.fxb {
            put("fxb", account_dir.join(fxb).display().to_string());
        }
        put("class", self.class.clone());
        put(
            "class-file",
            account_dir.join(&self.class_file).display().to_string(),
        );
        if !self.prompt.is_empty() {
            put("prompt", joined(&self.prompt));
        }
        for (name, value) in [
            ("sdk", &self.sdk),
            ("vocabulary-cache", &self.vocabulary_cache),
            ("kernel-inputs", &self.kernel_inputs),
            ("polylogy", &self.polylogy),
            ("fs-root", &self.fs_root),
            ("models-root", &self.models_root),
        ] {
            put(name, account_dir.join(value).display().to_string());
        }
        if let Some(busybox) = &self.node_busybox {
            put(
                "node-busybox",
                account_dir.join(busybox).display().to_string(),
            );
        }
        put("endpoint", self.endpoint.name().to_owned());
        put("prompt-length", joined(&self.prompt_length));
        put("max-tokens", joined(&self.max_tokens));
        put("concurrency", joined(&self.concurrency));
        put("requests", self.requests.to_string());
        put("warmup", self.warmup.to_string());
        put("blocks", self.blocks.to_string());
        put("warmup-blocks", self.warmup_blocks.to_string());
        if let Some(memory) = self.vm_memory {
            put("vm-memory", memory.to_string());
        }
        put("vm-memory-seconds", self.vm_memory_seconds.to_string());
        if let Some(cpus) = self.vm_cpus {
            put("vm-cpus", cpus.to_string());
        }
        if let Some(node) = self.vm_numa {
            put("vm-numa", node.to_string());
        }
        put("load-seconds", self.load_seconds.to_string());
        put("request-seconds", self.request_seconds.to_string());
        put("vm-seconds", self.vm_seconds.to_string());
        if let Some(port) = self.hold {
            put("hold", port.to_string());
        }
        for argument in &self.gateway_arguments {
            out.push(format!("--gateway-argument={argument}"));
        }
        for input in &self.input {
            out.push(format!("--input={input}"));
        }
        for setup in &self.setup {
            out.push(format!("--setup={setup}"));
        }
        for parameter in &self.own_parameters {
            out.push(format!("--own-parameter={parameter}"));
        }
        if let Some(probe) = &self.block_probe {
            out.push(format!("--block-probe={probe}"));
        }
        if self.local_server_log {
            out.push("--local-server-log".to_owned());
        }
        out
    }
}

/// Runs the role the arguments name.
pub fn worker(arguments: &Experiment) -> Outcome<()> {
    match arguments.role {
        Role::Local => Err(Fault::new("the local role needs the build layout")),
        Role::Node => node(arguments),
        Role::Guest => guest(arguments).inspect_err(|failed| {
            if let Some(run_directory) = &arguments.run
                && let Err(error) = write_file(
                    &run_directory.join("control/guest-fault.txt"),
                    &format!("{failed}\n"),
                )
            {
                ::wasm_direct_core::tracing::warn!(
                    "failed to write the guest fault: {error}"
                );
            }
        }),
    }
}

fn fault(
    context: impl std::fmt::Display,
    source: impl std::fmt::Display,
) -> Fault {
    Fault::new(format!("{context}: {source}"))
}

pub(crate) fn read_json(path: &Path) -> Outcome<Value> {
    let text = std::fs::read_to_string(path)
        .map_err(|source| fault(path.display(), source))?;
    serde_json::from_str(&text).map_err(|source| fault(path.display(), source))
}

fn write_json(path: &Path, value: &Value) -> Outcome<()> {
    write_file(path, &format!("{value}\n"))
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|&value| value.to_owned()).collect()
}

/// Values as one comma-separated word.
fn joined<T: ToString>(values: &[T]) -> String {
    values
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// The unsigned integers a plan keeps under `key`.
fn list(plan: &Value, key: &str) -> Vec<u64> {
    plan[key]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_u64)
        .collect()
}

/// A count as a real number.
fn real(count: usize) -> f64 {
    f64::from(u32::try_from(count).unwrap_or(u32::MAX))
}

// ------------------------------------------------------------------ local

pub fn local(layout: &Layout, arguments: &Experiment) -> Outcome<()> {
    if arguments.node.is_empty() {
        return Err(Fault::new("the local role needs --node or RNGD_NODE"));
    }
    let hardware_lock = arguments.hardware_lock()?;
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
            .map_err(|source| fault(official.display(), source))?;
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
            format!("CC={}", layout.cc),
            "-j16".to_owned(),
            "modules".to_owned(),
        ],
        None,
        &[],
    )?;
    let runner = std::fs::read_link("/proc/self/exe")
        .map_err(|source| fault("runner executable", source))?;
    let account_dir = ssh("pwd -P")?;
    let account_dir = Path::new(account_dir.trim_end_matches('\n'));
    if !account_dir.is_absolute()
        || account_dir.to_string_lossy().contains('\n')
    {
        return Err(Fault::new(
            "the node returned an invalid account directory",
        ));
    }
    let remote_root = account_dir.join(&arguments.remote);
    let hardware_lock = account_dir.join(hardware_lock);
    let remote = remote_root.join(format!("run-{}", std::process::id()));
    let at = |name: &str| remote.join(name).display().to_string();
    // The run directories belong to the ssh user, wherever `--remote` sits.
    // Each module keeps its own name, the name polylogy reads back after
    // the load, in a directory of its arm.
    ssh(&format!(
        "sudo -n install -d -o \"$(id -un)\" {} {} {} {} {} {} {}",
        shell_word(&remote_root.display().to_string()),
        shell_word(&at("")),
        shell_word(&at("gateway")),
        shell_word(&at("control")),
        shell_word(&at("own")),
        shell_word(&at("official")),
        shell_word(&at("files"))
    ))?;
    scp(&runner, &at("runner"))?;
    scp(&layout.object(), &at(&format!("own/{MODULE}.ko")))?;
    scp(
        &official.join(format!("src/{MODULE}.ko")),
        &at(&format!("official/{MODULE}.ko")),
    )?;
    if arguments.goal.serves_guest() {
        let guest = arguments.guest.as_ref().ok_or_else(|| {
            Fault::new("goals 2 and 3 serve the image --guest names")
        })?;
        scp(
            &gateway(layout, &arguments.gateway_target)?,
            &at("gateway/wasm-direct"),
        )?;
        scp(&layout.object(), &at("gateway/furiosa_rngd.ko"))?;
        scp(guest, &at("guest.poly"))?;
        if arguments.goal.serves_requests() {
            let works = match &arguments.fs_works {
                Some(works) => works.clone(),
                None => fs_works(layout, &arguments.gateway_target)?,
            };
            scp(&works, &at("wasm_direct_fs.poly"))?;
        }
    }
    for file in &arguments.run_files {
        let name = file
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .ok_or_else(|| {
                Fault::new(format!(
                    "{}: a run file names a file",
                    file.display()
                ))
            })?;
        scp(file, &at(&format!("files/{name}")))?;
    }
    if let Some(prepared) = &arguments.prepare {
        return write_json(
            prepared,
            &json!({
                "node": arguments.node, "run": remote,
                "arguments": arguments.forwarded(&remote, account_dir, &hardware_lock),
                "out": arguments.out, "keep": arguments.keep,
            }),
        );
    }
    // The node role runs on the NUMA node its VMs take.
    let mut line = match arguments.vm_numa {
        Some(node) => format!(
            "sudo -n numactl --cpunodebind={node} --membind={node} {}",
            shell_word(&at("runner"))
        ),
        None => format!("sudo -n {}", shell_word(&at("runner"))),
    };
    for word in arguments.forwarded(&remote, account_dir, &hardware_lock) {
        line.push(' ');
        line.push_str(&shell_word(&word));
    }
    // A held arm answers on this machine's port through the session.
    let mut session = Vec::new();
    if let Some(port) = arguments.hold {
        session.push("-L".to_owned());
        session.push(format!("{port}:127.0.0.1:{port}"));
        ::wasm_direct_core::tracing::info!(
            port,
            release = %remote.join("control/release").display(),
            "the arm holds once it serves; the release file on the node ends the hold",
        );
    }
    session.push(arguments.node.clone());
    session.push(line);
    let (finished, _) = tolerate(Path::new("ssh"), &session, None, &[])?;
    fetch(
        &arguments.node,
        &remote,
        &arguments.out,
        &arguments.keep,
        finished,
    )
}

fn fetch(
    node: &str,
    remote: &Path,
    out: &Path,
    keep: &Path,
    finished: bool,
) -> Outcome<()> {
    let at = |name: &str| remote.join(name).display().to_string();
    let fetched = tolerate(
        Path::new("scp"),
        &[
            format!("{node}:{}", at("control/results.json")),
            out.display().to_string(),
        ],
        None,
        &[],
    );
    let kept = keep.join(
        remote
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default(),
    );
    make_directory(&kept)?;
    if let Err(error) = tolerate(
        Path::new("scp"),
        &[
            "-r".to_owned(),
            format!("{node}:{}", at("control")),
            format!("{node}:{}", at("vm.log")),
            kept.display().to_string(),
        ],
        None,
        &[],
    ) {
        ::wasm_direct_core::tracing::warn!(
            "failed to run a node command: {error}"
        );
    }
    ::wasm_direct_core::tracing::info!(
        logs = %kept.display(),
        "the node logs landed",
    );
    if let Err(error) = tolerate(
        Path::new("ssh"),
        &[
            node.to_owned(),
            format!(
                "sudo -n rm -rf -- {}",
                shell_word(&remote.display().to_string())
            ),
        ],
        None,
        &[],
    ) {
        ::wasm_direct_core::tracing::warn!(
            "failed to run a node command: {error}"
        );
    }
    if !finished || !fetched.is_ok_and(|(copied, _)| copied) {
        return Err(Fault::new(format!(
            "the node role ended before its results landed; {}",
            remote.display()
        )));
    }
    let results = read_json(out)?;
    ::wasm_direct_core::tracing::info!(
        parity = %results["comparison"]["parity"],
        "the experiment finished",
    );
    Ok(())
}

/// Prepared experiments with distinct card sets, sharing the hardware lock
/// of their joined card set.
#[derive(Clone, Debug, clap::Args)]
pub struct Batch {
    /// Local entries written by `experiment --prepare`, one per model.
    #[arg(
        long,
        required_unless_present = "manifest",
        conflicts_with = "manifest"
    )]
    pub prepared: Vec<PathBuf>,
    /// The staged entries consumed by the node coordinator.
    #[arg(long, hide = true)]
    pub manifest: Option<PathBuf>,
}

fn entry_text<'a>(entry: &'a Value, name: &str) -> Outcome<&'a str> {
    entry[name]
        .as_str()
        .ok_or_else(|| fault("batch entry", name))
}

/// A local batch ships its entries, waits for the node coordinator and
/// collects each experiment through the single-run collection path.
pub fn batch(arguments: &Batch) -> Outcome<()> {
    if let Some(manifest) = &arguments.manifest {
        return node_batch(&read_json(manifest)?);
    }
    let entries = arguments
        .prepared
        .iter()
        .map(|path| read_json(path))
        .collect::<Outcome<Vec<_>>>()?;
    let first = entries
        .first()
        .ok_or_else(|| Fault::new("a batch names its prepared experiments"))?;
    let node = entry_text(first, "node")?;
    let remote = Path::new(entry_text(first, "run")?);
    for entry in &entries {
        if entry_text(entry, "node")? != node {
            return Err(Fault::new("a batch shares one NPU node"));
        }
    }
    let manifest = arguments.prepared[0].with_extension("batch.json");
    write_json(&manifest, &json!(entries))?;
    let staged = remote.join("control/batch.json");
    run(
        Path::new("scp"),
        &[
            manifest.display().to_string(),
            format!("{node}:{}", staged.display()),
        ],
        None,
        &[],
    )?;
    let command = format!(
        "sudo -n {} batch --manifest {}",
        shell_word(&remote.join("runner").display().to_string()),
        shell_word(&staged.display().to_string())
    );
    let (finished, _) =
        tolerate(Path::new("ssh"), &[node.to_owned(), command], None, &[])?;
    let mut failures = Vec::new();
    for entry in &entries {
        if let Err(error) = fetch(
            node,
            Path::new(entry_text(entry, "run")?),
            Path::new(entry_text(entry, "out")?),
            Path::new(entry_text(entry, "keep")?),
            finished,
        ) {
            failures.push(error.to_string());
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(Fault::new(failures.join("; ")))
    }
}

fn node_batch(entries: &Value) -> Outcome<()> {
    let entries = entries
        .as_array()
        .ok_or_else(|| Fault::new("a batch contains an array of entries"))?;
    let mut experiments = Vec::new();
    let mut cards = std::collections::BTreeSet::new();
    let mut runs = std::collections::BTreeSet::new();
    for entry in entries {
        let words = entry["arguments"]
            .as_array()
            .ok_or_else(|| {
                Fault::new("a batch entry carries its node arguments")
            })?
            .iter()
            .map(|word| {
                word.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| Fault::new("a node argument is a string"))
            })
            .collect::<Outcome<Vec<_>>>()?;
        let command = <Experiment as clap::Args>::augment_args(
            clap::Command::new("experiment"),
        );
        let matches = command
            .try_get_matches_from(words)
            .map_err(|error| fault("batch arguments", error))?;
        let experiment =
            <Experiment as clap::FromArgMatches>::from_arg_matches(&matches)
                .map_err(|error| fault("batch arguments", error))?;
        if experiment.role != Role::Node
            || experiment.hold.is_some()
            || experiment.available.is_empty()
            || experiment.run.is_none()
        {
            return Err(Fault::new(
                "each batch entry runs the node role with an explicit card set and a finite run",
            ));
        }
        if !runs.insert(experiment.run.clone())
            || experiment.available.iter().any(|&card| !cards.insert(card))
        {
            return Err(Fault::new(
                "batch entries use distinct run directories and card sets",
            ));
        }
        experiments.push(experiment);
    }
    let hardware_lock = experiments
        .first()
        .ok_or_else(|| Fault::new("a batch names its prepared experiments"))?
        .hardware_lock()?;
    for experiment in &experiments {
        if experiment.hardware_lock()? != hardware_lock {
            return Err(Fault::new("a batch shares one hardware lock path"));
        }
    }
    let cards = cards.into_iter().collect::<Vec<_>>();
    let lock_path = lock_path(hardware_lock, &cards);
    lock(&lock_path)?;
    let outcome = (|| {
        let required = experiments
            .iter()
            .map(|experiment| {
                vm_memory(experiment, experiment.run.as_deref().unwrap())
            })
            .sum::<u64>();
        let available = available_vm_memory();
        if required > available {
            return Err(Fault::new(format!(
                "the batch asks for {required} GiB across its VMs; {available} GiB is available"
            )));
        }
        let results = std::thread::scope(|scope| {
            let workers = experiments
                .iter()
                .map(|experiment| scope.spawn(move || node_locked(experiment)))
                .collect::<Vec<_>>();
            workers
                .into_iter()
                .map(|worker| {
                    worker.join().unwrap_or_else(|_| {
                        Err(Fault::new("a batch worker stopped"))
                    })
                })
                .collect::<Vec<_>>()
        });
        let failures = results
            .into_iter()
            .filter_map(Result::err)
            .map(|error| error.to_string())
            .collect::<Vec<_>>();
        if failures.is_empty() {
            Ok(())
        } else {
            Err(Fault::new(failures.join("; ")))
        }
    })();
    unlock(&lock_path);
    outcome
}

/// Builds the gateway (`wasm-direct` with `GATEWAY_FEATURES`) under
/// `target`, and answers its path.
pub(crate) fn gateway(layout: &Layout, target: &Path) -> Outcome<PathBuf> {
    run(
        Path::new("cargo"),
        &[
            "build".to_owned(),
            "--release".to_owned(),
            "--offline".to_owned(),
            "-j".to_owned(),
            layout.jobs.to_string(),
            "-p".to_owned(),
            "wasm-direct".to_owned(),
            "--no-default-features".to_owned(),
            "--features".to_owned(),
            GATEWAY_FEATURES.to_owned(),
            "--target-dir".to_owned(),
            target.display().to_string(),
        ],
        Some(&layout.repository),
        &[],
    )?;
    Ok(target.join("release/wasm-direct"))
}

/// Builds the wasm-direct-fs works image on the current PolyASM lane under
/// `target`, and answers its path.
pub(crate) fn fs_works(layout: &Layout, target: &Path) -> Outcome<PathBuf> {
    let target = target.join("fs-works");
    run(
        Path::new("rustup"),
        &[
            "run".to_owned(),
            FS_WORKS_LANE.to_owned(),
            "cargo".to_owned(),
            "rustc".to_owned(),
            "--offline".to_owned(),
            "--release".to_owned(),
            "-j".to_owned(),
            layout.jobs.to_string(),
            "--lib".to_owned(),
            "-p".to_owned(),
            "wasm-direct-fs".to_owned(),
            "--features".to_owned(),
            "works".to_owned(),
            "--target".to_owned(),
            FS_WORKS_TARGET.to_owned(),
            "--target-dir".to_owned(),
            target.display().to_string(),
            "--config".to_owned(),
            format!(
                "target.{FS_WORKS_TARGET}.rustflags=\
                 [\"-Zcodegen-backend={FS_WORKS_BACKEND}\"]"
            ),
            "-Zbuild-std=core,alloc".to_owned(),
            "--crate-type".to_owned(),
            "cdylib".to_owned(),
        ],
        Some(&layout.repository),
        &[],
    )?;
    Ok(target
        .join(FS_WORKS_TARGET)
        .join("release/wasm_direct_fs.poly"))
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

/// One `discover` run.
#[derive(Clone, Debug, clap::Args)]
pub struct Discover {
    /// The machine polylogy surveys, an ssh host; this machine when absent.
    #[arg(long)]
    pub node: Option<String>,
    /// The polylogy runtime (`wasm-direct-npu`) and control
    /// (`polylogy_control.poly`) on that machine.
    #[arg(long, env = "RNGD_POLYLOGY_DIR", default_value = POLYLOGY)]
    pub polylogy: PathBuf,
    /// The accelerator class polylogy keeps on file.
    #[arg(long, default_value = CLASS)]
    pub class: String,
}

/// Reports every function of the class `discover` names as polylogy
/// surveys it.
pub fn discover(arguments: &Discover) -> Outcome<()> {
    let node = arguments.node.as_deref();
    let class =
        polylogy_on(node, &arguments.polylogy, &json!({"op": "classes"}))?
            .as_array()
            .into_iter()
            .flatten()
            .find(|class| class["name"] == arguments.class.as_str())
            .cloned()
            .ok_or_else(|| {
                Fault::new(format!(
                    "polylogy keeps class {} on file",
                    arguments.class
                ))
            })?;
    let survey = polylogy_on(
        node,
        &arguments.polylogy,
        &json!({"op": "survey", "class": class}),
    )?;
    let rows = survey.as_array().cloned().unwrap_or_default();
    for row in &rows {
        ::wasm_direct_core::tracing::info!(
            function = row["function"]["address"].as_str().unwrap_or_default(),
            row = %row,
            "the function stands",
        );
    }
    ::wasm_direct_core::tracing::info!(
        class = arguments.class,
        functions = rows.len(),
        "the survey answered",
    );
    Ok(())
}

/// The accelerator class `--class` names, as polylogy keeps it on file;
/// where polylogy keeps none of that name (a node boot empties its state),
/// the description in `--class-file`, which the run's lease writes back.
fn class(arguments: &Experiment) -> Outcome<Value> {
    if let Some(class) = polylogy(arguments, &json!({"op": "classes"}))?
        .as_array()
        .into_iter()
        .flatten()
        .find(|class| class["name"] == arguments.class.as_str())
        .cloned()
    {
        return Ok(class);
    }
    read_json(&arguments.class_file)
        .ok()
        .filter(|class| class["name"] == arguments.class.as_str())
        .ok_or_else(|| {
            Fault::new(format!(
                "polylogy keeps class {} on file, and {} describes another",
                arguments.class,
                arguments.class_file.display()
            ))
        })
}

/// The functions of a class on this machine in PCI order, as polylogy
/// surveys them; `class` is the class itself or its name on file.
fn cards(arguments: &Experiment, class: &Value) -> Outcome<Vec<String>> {
    let survey = polylogy(arguments, &json!({"op": "survey", "class": class}))?;
    let mut found = survey
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| row["function"]["address"].as_str())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    found.sort();
    Ok(found)
}

/// The VM processors of a run: `--vm-cpus`, else the share of the CPUs of
/// the leased cards' NUMA node that `cards` take among the node's cards of
/// the class on that node; zero, every CPU of the node, where polylogy
/// surveys no node for them.
fn vm_cpus(
    arguments: &Experiment,
    class: &Value,
    cards: &[String],
) -> Outcome<usize> {
    if let Some(cpus) = arguments.vm_cpus {
        return Ok(cpus);
    }
    let survey = polylogy(arguments, &json!({"op": "survey", "class": class}))?;
    let rows = survey.as_array().into_iter().flatten().collect::<Vec<_>>();
    let numa = |address: &str| {
        rows.iter()
            .find(|row| row["function"]["address"].as_str() == Some(address))
            .and_then(|row| row["function"]["numa"].as_u64())
    };
    let Some(node) = cards.first().and_then(|card| numa(card)) else {
        return Ok(0);
    };
    let peers = rows
        .iter()
        .filter(|row| row["function"]["numa"].as_u64() == Some(node))
        .count();
    let list = std::fs::read_to_string(format!(
        "/sys/devices/system/node/node{node}/cpulist"
    ))
    .map_err(|source| fault("the NUMA node CPU list", source))?;
    Ok((cpu_count(&list) * cards.len() / peers.max(1)).max(1))
}

/// How many CPUs a `cpulist` names.
fn cpu_count(list: &str) -> usize {
    list.split(',')
        .filter_map(|range| {
            let (low, high) = range.split_once('-').unwrap_or((range, range));
            let (low, high) = (
                low.trim().parse::<usize>().ok()?,
                high.trim().parse::<usize>().ok()?,
            );
            Some(high.saturating_sub(low).saturating_add(1))
        })
        .sum()
}

/// Applies hardware actions through polylogy, in order; the first action
/// that answers an error ends the call with that error.
fn act(arguments: &Experiment, actions: &[Value]) -> Outcome<Value> {
    let outcomes =
        polylogy(arguments, &json!({"op": "act", "actions": actions}))?;
    match outcomes
        .as_array()
        .into_iter()
        .flatten()
        .find(|outcome| outcome.get("error").is_some())
    {
        Some(failed) => Err(Fault::new(format!("polylogy act: {failed}"))),
        None => Ok(outcomes),
    }
}

fn polylogy(arguments: &Experiment, call: &Value) -> Outcome<Value> {
    polylogy_on(None, &arguments.polylogy, call)
}

/// One polylogy control call on this machine, or over ssh on `node`, with
/// the runtime and control image under `root` there.
fn polylogy_on(
    node: Option<&str>,
    root: &Path,
    call: &Value,
) -> Outcome<Value> {
    static CONTROL: Mutex<()> = Mutex::new(());
    let _control = CONTROL
        .lock()
        .map_err(|error| fault("polylogy control", error))?;
    let runtime = root.join("wasm-direct-npu").display().to_string();
    let control = root.join("polylogy_control.poly").display().to_string();
    let words = ["run", "--namespace", "polylogy", "--name", "control"];
    let mut command = if let Some(node) = node {
        let mut command = Command::new("ssh");
        command
            .arg(node)
            .arg(format!("sudo -n {runtime} {} {control}", words.join(" ")));
        command
    } else {
        let mut command = Command::new(&runtime);
        command.args(words).arg(&control);
        command
    };
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|source| fault("polylogy", source))?;
    if let Some(mut stdin) = child.stdin.take()
        && let Err(error) = stdin.write_all(call.to_string().as_bytes())
    {
        ::wasm_direct_core::tracing::warn!(
            "failed to write a polylogy call: {error}"
        );
    }
    let output = child
        .wait_with_output()
        .map_err(|source| fault("polylogy", source))?;
    let text = String::from_utf8_lossy(&output.stdout);
    let reply: Value = text
        .lines()
        .rev()
        .find_map(|line| serde_json::from_str(line).ok())
        .ok_or_else(|| Fault::new(format!("polylogy answered {text}")))?;
    reply
        .get("ok")
        .cloned()
        .ok_or_else(|| Fault::new(format!("polylogy: {reply}")))
}

/// The holder line this node role writes into the hardware lock: the runner
/// name and the process that holds the cards.
fn holder() -> String {
    format!("{OWNER} {}", std::process::id())
}

/// The hardware lock of a card set: the node's lock when the run takes every
/// card, and for the card numbers `--available` names a lock named after
/// them, so runs over disjoint card sets hold their locks side by side.
fn lock_path(base: &Path, cards: &[usize]) -> PathBuf {
    if cards.is_empty() {
        return base.to_path_buf();
    }
    let mut cards = cards.to_vec();
    cards.sort_unstable();
    cards.dedup();
    let names = cards.iter().map(ToString::to_string).collect::<Vec<_>>();
    let mut name = base.as_os_str().to_os_string();
    name.push(format!(".{}", names.join("-")));
    name.into()
}

/// Takes the hardware lock of `cards`. A lock whose holder line names a
/// runner process that has ended passes to this run; every other holder
/// keeps it until it lets go.
fn lock(lock: &Path) -> Outcome<()> {
    if !lock.is_absolute() || !lock.parent().is_some_and(Path::is_dir) {
        return Err(Fault::new(format!(
            "the hardware lock needs an existing parent directory: {}",
            lock.display()
        )));
    }
    let mine = holder();
    loop {
        if std::fs::create_dir(lock).is_ok() {
            return write_file(&lock.join("owner"), &format!("{mine}\n"));
        }
        let owner =
            std::fs::read_to_string(lock.join("owner")).unwrap_or_default();
        let ended = owner
            .trim()
            .strip_prefix(OWNER)
            .and_then(|pid| pid.trim().parse::<u32>().ok())
            .is_some_and(|pid| !Path::new(&format!("/proc/{pid}")).exists());
        if ended {
            ::wasm_direct_core::tracing::info!(
                owner = owner.trim(),
                "the hardware lock passes on from an ended runner",
            );
            if let Err(error) = std::fs::remove_dir_all(lock) {
                ::wasm_direct_core::tracing::warn!(
                    "failed to remove a hardware lock: {error}"
                );
            }
            continue;
        }
        ::wasm_direct_core::tracing::info!(
            lock = %lock.display(),
            owner = owner.trim(),
            "the hardware lock has a holder",
        );
        std::thread::sleep(Duration::from_secs(POLL_SECONDS));
    }
}

fn unlock(lock: &Path) {
    if std::fs::read_to_string(lock.join("owner"))
        .is_ok_and(|owner| owner.trim() == holder())
        && let Err(error) = std::fs::remove_dir_all(lock)
    {
        ::wasm_direct_core::tracing::warn!(
            "failed to remove a hardware lock: {error}"
        );
    }
}

fn node(arguments: &Experiment) -> Outcome<()> {
    let lock_path = lock_path(arguments.hardware_lock()?, &arguments.available);
    lock(&lock_path)?;
    let outcome = node_locked(arguments);
    unlock(&lock_path);
    outcome
}

fn node_locked(arguments: &Experiment) -> Outcome<()> {
    let run_directory = arguments
        .run
        .clone()
        .ok_or_else(|| Fault::new("the node role names its --run"))?;
    let control = run_directory.join("control");
    let class = class(arguments)?;
    let all = cards(arguments, &class)?;
    let available: Vec<usize> = if arguments.available.is_empty() {
        (0..all.len()).collect()
    } else {
        arguments.available.clone()
    };
    let mut plan = plan(arguments, &run_directory)?;
    let npus = arguments
        .npus
        .or_else(|| {
            plan["reference"]["chips"]
                .as_u64()
                .and_then(|chips| usize::try_from(chips).ok())
        })
        .unwrap_or(available.len());
    let exclude = (0..all.len())
        .filter(|number| !available.contains(number))
        .map(|number| all[number].clone())
        .collect::<Vec<_>>();
    plan["class"] = class.clone();
    plan["npus"] = json!(npus);
    (|| {
        memory_room(arguments, &run_directory);
        let report = acquire(arguments, &class, npus, &exclude)?;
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
            let vcpus = vm_cpus(arguments, &class, &cards)?;
            plan["cards"] = json!(cards);
            if arguments.goal.serves_requests() {
                plan["gateway"] =
                    stage_root(&run_directory, &arguments.staging()?)?;
            }
            write_json(&control.join("plan.json"), &plan)?;
            boot(arguments, &run_directory, &lease, vcpus)
        })();
        if let Err(error) =
            polylogy(arguments, &json!({"op": "release", "lease": lease}))
        {
            ::wasm_direct_core::tracing::warn!(
                "failed to release a lease: {error}"
            );
        }
        booted
    })()
}

/// Leases `npus` cards of the class through polylogy in VFIO mode; the
/// request carries `class`, which polylogy writes to its state ahead of the
/// grant. Cards a lease of an ended holder still names come free when that
/// lease lapses, so a busy answer retries every `POLL_SECONDS` for two lease
/// lifetimes.
fn acquire(
    arguments: &Experiment,
    class: &Value,
    npus: usize,
    exclude: &[String],
) -> Outcome<Value> {
    let deadline = Instant::now() + Duration::from_millis(2 * LEASE_TTL_MS);
    loop {
        let answer = polylogy(
            arguments,
            &json!({"op": "acquire", "holder": OWNER, "pid": std::process::id(),
            "demand": {"class": arguments.class, "request": npus, "limit": npus,
            "mode": "vfio", "exclude": exclude}, "class": class}),
        );
        match answer {
            Err(busy)
                if busy.to_string().contains("ResourceBusy")
                    && Instant::now() < deadline =>
            {
                ::wasm_direct_core::tracing::info!(
                    "the cards stand leased, the acquire follows: {busy}",
                );
                std::thread::sleep(Duration::from_secs(POLL_SECONDS));
            }
            other => return other,
        }
    }
}

/// One member of a zip archive, read through `unzip`.
fn unzip(archive: &Path, member: &str) -> Outcome<Vec<u8>> {
    let output = Command::new("unzip")
        .arg("-p")
        .arg(archive)
        .arg(member)
        .output()
        .map_err(|source| fault("unzip", source))?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(fault(
            archive.display(),
            String::from_utf8_lossy(&output.stderr),
        ))
    }
}

/// The manifest of an FXB.
fn manifest(fxb: &Path) -> Outcome<Value> {
    serde_json::from_slice(&unzip(fxb, "manifest.json")?)
        .map_err(|source| fault(fxb.display(), source))
}

/// The chip count of an FXB: the first entry of `binary_shape` in the CBOR
/// header of its first EDF member, a header behind an 8-byte little-endian
/// length.
fn edf_chips(fxb: &Path) -> Outcome<u64> {
    let listing = Command::new("unzip")
        .arg("-Z1")
        .arg(fxb)
        .output()
        .map_err(|source| fault("unzip", source))?;
    let mut members = String::from_utf8_lossy(&listing.stdout)
        .lines()
        .filter(|name| name.ends_with(".edf"))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    members.sort();
    let first = members.first().ok_or_else(|| {
        Fault::new(format!("{}: an FXB carries EDF members", fxb.display()))
    })?;
    let edf = unzip(fxb, first)?;
    let length = edf
        .get(..8)
        .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
        .map(u64::from_le_bytes)
        .and_then(|length| usize::try_from(length).ok())
        .unwrap_or_default();
    let header = edf
        .get(8..8usize.saturating_add(length))
        .unwrap_or(&edf[..]);
    let key = b"\x6cbinary_shape";
    let at = header
        .windows(key.len())
        .position(|window| window == key)
        .map(|at| at + key.len())
        .ok_or_else(|| {
            Fault::new(format!("{first}: the EDF header names binary_shape"))
        })?;
    // `at` holds the array head; its first element follows.
    match header.get(at + 1..) {
        Some([small @ 0..=0x17, ..]) => Ok(u64::from(*small)),
        Some([0x18, byte, ..]) => Ok(u64::from(*byte)),
        Some([0x19, high, low, ..]) => {
            Ok(u64::from(u16::from_be_bytes([*high, *low])))
        }
        _ => Err(Fault::new(format!(
            "{first}: binary_shape opens with an unsigned integer"
        ))),
    }
}

/// The serve release of an SDK environment: the `furiosa_llm-<release>`
/// distribution its site-packages carries.
fn sdk_release(sdk: &Path) -> Option<String> {
    for python in std::fs::read_dir(sdk.join("lib")).ok()?.flatten() {
        let Ok(entries) =
            std::fs::read_dir(python.path().join("site-packages"))
        else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(release) = name
                .strip_prefix("furiosa_llm-")
                .and_then(|rest| rest.strip_suffix(".dist-info"))
            {
                return Some(release.to_owned());
            }
        }
    }
    None
}

/// The year and minor of a release: `2026.3` for `2026.3.0-rc.5`.
fn series(release: &str) -> String {
    release.split('.').take(2).collect::<Vec<_>>().join(".")
}

/// The model directory's newest FXB built for the serve series of the SDK,
/// else its newest FXB.
fn fxb_for(arguments: &Experiment) -> Outcome<PathBuf> {
    let wanted = sdk_release(&arguments.sdk).map(|release| series(&release));
    let model = arguments.model()?;
    let mut found = Vec::new();
    for entry in std::fs::read_dir(model)
        .map_err(|source| fault(model.display(), source))?
        .flatten()
    {
        let path = entry.path();
        if path.extension().is_none_or(|extension| extension != "fxb") {
            continue;
        }
        let manifest = manifest(&path)?;
        let release = manifest["versions"]["furiosa_llm"]["version"]
            .as_str()
            .map(series);
        let created = manifest["created_at"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        found.push((release.is_some() && release == wanted, created, path));
    }
    found
        .into_iter()
        .max()
        .map(|(_, _, path)| path)
        .ok_or_else(|| {
            Fault::new(format!(
                "{}: the model directory carries artifact.json or an FXB",
                model.display()
            ))
        })
}

/// The official artifact of the model: its kind, path, devices, chip count
/// and the words it adds to the serve command.
fn reference(arguments: &Experiment) -> Outcome<Value> {
    let artifact_path = arguments.model()?.join("artifact.json");
    if arguments.fxb.is_none() && artifact_path.is_file() {
        let artifact = read_json(&artifact_path)?;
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
        let mut chips = devices
            .iter()
            .filter_map(|device| device.split(':').nth(1))
            .collect::<Vec<_>>();
        chips.sort_unstable();
        chips.dedup();
        return Ok(
            json!({"kind": "artifact", "path": artifact_path.display().to_string(),
            "devices": devices.join(","), "chips": chips.len(), "serve": []}),
        );
    }
    let fxb = match &arguments.fxb {
        Some(fxb) => fxb.clone(),
        None => fxb_for(arguments)?,
    };
    let manifest = manifest(&fxb)?;
    let chips = edf_chips(&fxb)?;
    let parallel = &manifest["parallel_config"];
    let size = |key: &str| parallel[key].as_u64().unwrap_or(1).to_string();
    Ok(
        json!({"kind": "fxb", "path": fxb.display().to_string(), "chips": chips,
        "devices": (0..chips).map(|chip| format!("npu:{chip}")).collect::<Vec<_>>().join(","),
        "parallel": parallel, "versions": manifest["versions"],
        "serve": ["--fxb", fxb.display().to_string(), "-tp", size("tensor_parallel_size"),
            "-pp", size("pipeline_parallel_size")]}),
    )
}

/// The ids a request's prompt draws from: the model's vocabulary, at most
/// the first 32000.
pub(crate) fn vocabulary(config: &Value) -> u64 {
    config["vocab_size"]
        .as_u64()
        .or_else(|| config["text_config"]["vocab_size"].as_u64())
        .unwrap_or(32000)
        .min(32000)
}

/// The gateway's command line over the run root `run_directory`: its
/// binary under `gateway/`, its fs root `fs/`, its cache, home and watcher
/// directories under `scratch` and its listener on `host`.
pub(crate) fn gateway_command(
    run_directory: &Path,
    scratch: &Path,
    host: &str,
    port: u16,
) -> Vec<String> {
    let at = |name: &str| run_directory.join(name).display().to_string();
    let scratch = |name: &str| scratch.join(name).display().to_string();
    vec![
        at("gateway/wasm-direct"),
        "gateway".to_owned(),
        "--fs-root".to_owned(),
        at("fs"),
        "--deployments".to_owned(),
        "deployments".to_owned(),
        "--watcher-dir".to_owned(),
        scratch("watch"),
        "--addr".to_owned(),
        format!("{host}:{port}"),
        "--max-local-threads".to_owned(),
        "1".to_owned(),
    ]
}

/// The shapes, arms, blocks and server commands the guest role reads.
fn plan(arguments: &Experiment, run_directory: &Path) -> Outcome<Value> {
    if arguments.goal == Goal::Run {
        return run_plan(arguments, run_directory);
    }
    let model = arguments.model()?;
    let config = read_json(&model.join("config.json"))?;
    let reference = reference(arguments)?;
    let served = model
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let vocabulary = vocabulary(&config);
    let sdk = arguments.sdk.display().to_string();
    // The vendor serve is an external Python program whose interface is its
    // environment; the gateway takes its directories as arguments.
    let vendor = json!([
        "XDG_CACHE_HOME=/tmp/cache",
        "HOME=/tmp/home",
        "HF_HOME=/tmp/hf",
        "HF_HUB_OFFLINE=1",
        "TRANSFORMERS_OFFLINE=1",
        "PYTHONDONTWRITEBYTECODE=1",
        format!(
            "TIKTOKEN_RS_CACHE_DIR={}",
            arguments.vocabulary_cache.display()
        )
    ]);
    let mut official = json!([
        format!("{sdk}/bin/furiosa-llm"),
        "serve".to_owned(),
        model.display().to_string(),
        "--served-model-name".to_owned(),
        served.clone(),
        "--host".to_owned(),
        "0.0.0.0".to_owned(),
        "--port".to_owned(),
        PORT.to_string(),
        "--devices".to_owned(),
        reference["devices"].clone(),
        "-dp".to_owned(),
        "1".to_owned(),
        "--no-enable-jit-compilation".to_owned(),
    ]);
    if let Some(words) = official.as_array_mut() {
        words
            .extend(reference["serve"].as_array().cloned().unwrap_or_default());
    }
    let at = |name: &str| run_directory.join(name).display().to_string();
    let ours = match arguments.goal {
        Goal::Driver => {
            json!({"name": "own-driver", "module": at(&format!("own/{MODULE}.ko")),
                "parameters": arguments.own_parameters, "environment": vendor, "command": official.clone()})
        }
        Goal::Compiler | Goal::Gateway | Goal::Run => {
            let mut command = json!(gateway_command(
                run_directory,
                Path::new("/tmp"),
                "0.0.0.0",
                PORT
            ));
            if let Some(words) = command.as_array_mut() {
                // Goal 2 reads every stage's own time from the run and task
                // lines the card session of the gateway traces per record.
                words.extend(
                    arguments
                        .gateway_arguments
                        .iter()
                        .map(|argument| json!(argument)),
                );
            }
            let name = if arguments.goal == Goal::Compiler {
                "polytime"
            } else {
                "gateway"
            };
            // the gateway's RNGD machine reaches the cards through the own
            // module's nodes, as the run of goal 4 does
            json!({"name": name, "kind": "gateway", "module": at(&format!("own/{MODULE}.ko")),
                "parameters": [], "command": command})
        }
    };
    // Goal 2 runs the official arm on the own module as well, whose PE
    // request trace times every official EDF task.
    let traced = arguments.goal == Goal::Compiler;
    let official_module = if traced {
        at(&format!("own/{MODULE}.ko"))
    } else {
        at(&format!("official/{MODULE}.ko"))
    };
    let official_parameters = if traced {
        json!(["pe_trace=1"])
    } else {
        json!([])
    };
    let name = ours["name"].as_str().unwrap_or_default().to_owned();
    // ABBA: the arm under study opens, the official arm follows on the
    // cards that arm handed back, and the order turns every two blocks.
    // The warm-up blocks run both arms in turn, the arm under study first:
    // its own module takes back the PE groups an earlier VM left owned,
    // where the vendor module answers -16 (EBUSY). A held run serves the
    // arm under study in its one block.
    let (blocks, warmup_blocks) = if arguments.hold.is_some() {
        (vec![name.clone()], 0)
    } else {
        let blocks = (0..arguments.warmup_blocks)
            .map(|index| {
                if index % 2 == 0 {
                    name.clone()
                } else {
                    "official".to_owned()
                }
            })
            .chain((0..arguments.blocks.max(1)).map(|index| match index % 4 {
                0 | 3 => name.clone(),
                _ => "official".to_owned(),
            }))
            .collect::<Vec<_>>();
        (blocks, arguments.warmup_blocks)
    };
    let mut arms = serde_json::Map::new();
    arms.insert(name.clone(), ours);
    arms.insert(
        "official".to_owned(),
        json!({"name": "official", "module": official_module, "parameters": official_parameters,
            "environment": vendor, "command": official}),
    );
    Ok(
        json!({"served": served, "goal": arguments.goal.number(), "reference": reference,
        "vocabulary": vocabulary, "prompt": arguments.prompt, "endpoint": arguments.endpoint.name(),
        "prompt_lengths": arguments.prompt_length, "max_tokens": arguments.max_tokens,
        "concurrency": arguments.concurrency, "requests": arguments.requests,
        "warmup": arguments.warmup, "request_seconds": arguments.request_seconds,
        "load_seconds": arguments.load_seconds, "ours": name, "blocks": blocks,
        "warmup_blocks": warmup_blocks, "arms": arms, "trace": traced,
        "probe": arguments.block_probe, "hold": arguments.hold,
        "local_log": arguments.local_server_log,
        "vm_seconds": arguments.vm_seconds}),
    )
}

/// The plan of goal 4: the run command over the guest image, the directory
/// of the run files, the setup runs and the cases.
fn run_plan(arguments: &Experiment, run_directory: &Path) -> Outcome<Value> {
    let work = arguments
        .work
        .as_deref()
        .ok_or_else(|| Fault::new("goal 4 runs the work --work names"))?;
    let at = |name: &str| run_directory.join(name).display().to_string();
    let command = |work: &str| -> Outcome<Vec<String>> {
        let (namespace, name) = work.split_once('/').ok_or_else(|| {
            Fault::new(format!("{work}: a work reads NAMESPACE/NAME"))
        })?;
        let mut command = vec![
            at("gateway/wasm-direct"),
            "run".to_owned(),
            "--namespace".to_owned(),
            namespace.to_owned(),
            "--name".to_owned(),
            name.to_owned(),
        ];
        command.extend(arguments.gateway_arguments.iter().cloned());
        command.push(at("guest.poly"));
        Ok(command)
    };
    let setups = arguments
        .setup
        .iter()
        .map(|setup| {
            let (work, input) = setup.split_once('=').ok_or_else(|| {
                Fault::new(format!(
                    "{setup}: a setup reads NAMESPACE/NAME=INPUT"
                ))
            })?;
            Ok(json!({"work": work, "command": command(work)?, "input": input}))
        })
        .collect::<Outcome<Vec<_>>>()?;
    Ok(
        json!({"goal": arguments.goal.number(), "work": work, "command": command(work)?,
        "module": at(&format!("own/{MODULE}.ko")),
        "files": at("files"), "setups": setups, "inputs": arguments.input,
        "warmup": arguments.warmup, "requests": arguments.requests,
        "load_seconds": arguments.load_seconds, "vm_seconds": arguments.vm_seconds}),
    )
}

/// The prompt of one request: `--prompt` when the plan carries one, else a
/// window of `length` ids of its own for each ordinal.
fn prompt_ids(plan: &Value, length: u64, ordinal: u64) -> Value {
    if plan["prompt"].as_array().is_some_and(|ids| !ids.is_empty()) {
        return plan["prompt"].clone();
    }
    let span = plan["vocabulary"]
        .as_u64()
        .unwrap_or(32000)
        .saturating_sub(1000)
        .max(1);
    json!(
        (0..length)
            .map(|index| 1000 + (index * 7919 + ordinal * 104_729) % span)
            .collect::<Vec<_>>()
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
    if let Some(mut stdin) = child.stdin.take()
        && let Err(error) = stdin.write_all(request.to_string().as_bytes())
    {
        ::wasm_direct_core::tracing::warn!(
            "failed to write a request: {error}"
        );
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

/// What a gateway run root stages: the wasm-direct-fs root it links, the
/// model it serves (a directory under `models_root`, which the fs root's
/// `models/` mirrors) and the tokens one sequence holds.
pub(crate) struct Staging<'a> {
    pub(crate) fs_root: &'a Path,
    pub(crate) model: &'a Path,
    pub(crate) models_root: &'a Path,
    pub(crate) capacity: u64,
}

/// The tokens one sequence of `prompt_lengths` and `max_tokens` holds, in
/// whole blocks of 64.
pub(crate) fn capacity(prompt_lengths: &[u64], max_tokens: &[u64]) -> u64 {
    (prompt_lengths.iter().max().copied().unwrap_or(0)
        + max_tokens.iter().max().copied().unwrap_or(0))
    .div_ceil(64)
        * 64
}

/// The gateway's run root: the fs root's objects linked and its rows
/// copied, its deployment records and recorded requests cleared, the guest
/// imported under `guests/`, one deployment record named as the served
/// model.
pub(crate) fn stage_root(
    run_directory: &Path,
    staging: &Staging<'_>,
) -> Outcome<Value> {
    let root = run_directory.join("fs");
    make_directory(&root)?;
    run(
        Path::new("cp"),
        &[
            "-al".to_owned(),
            staging.fs_root.join("objects").display().to_string(),
            root.join("objects").display().to_string(),
        ],
        None,
        &[],
    )?;
    run(
        Path::new("cp"),
        &[
            "-a".to_owned(),
            staging.fs_root.join("table").display().to_string(),
            root.join("table").display().to_string(),
        ],
        None,
        &[],
    )?;
    make_directory(&root.join("stats"))?;
    for directory in ["deployments", "requests"] {
        clear_fs(run_directory, &root, directory);
    }
    let relative =
        staging
            .model
            .strip_prefix(staging.models_root)
            .map_err(|_| {
                Fault::new(format!(
                    "{} lies outside {}",
                    staging.model.display(),
                    staging.models_root.display()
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
    let capacity = staging.capacity;
    let served = staging
        .model
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let record = json!({"module": module, "files": files, "capacity": capacity, "replay": 8,
        "placement": {"mode": "auto"}, "reference": staging.model.display().to_string()});
    let put = fs_call(
        run_directory,
        &root,
        "put",
        json!({"name": format!("deployments/{served}"), "text": record.to_string()}),
    );
    Ok(json!({"import": imported, "deployment": record, "put": put}))
}

/// The bytes of every file under `path`, its subdirectories included.
fn tree_bytes(path: &Path) -> u64 {
    match std::fs::metadata(path) {
        Ok(meta) if meta.is_dir() => std::fs::read_dir(path)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| tree_bytes(&entry.path()))
            .sum(),
        Ok(meta) => meta.len(),
        Err(_) => 0,
    }
}

/// The VM memory in GiB a run asks for: `--vm-memory`, else the bytes the
/// run holds resident (the model directory with its artifact and parameter
/// directories, and the guest image a gateway serves) over the base the
/// serve itself takes.
fn vm_memory(arguments: &Experiment, run_directory: &Path) -> u64 {
    if let Some(memory) = arguments.vm_memory {
        return memory;
    }
    let mut bytes = arguments.model.as_deref().map_or(0, tree_bytes);
    if arguments.goal.serves_guest() {
        bytes += tree_bytes(&run_directory.join("guest.poly"));
    }
    bytes += tree_bytes(&run_directory.join("files"));
    let base = if arguments.goal == Goal::Gateway {
        GATEWAY_BASE_GIB
    } else {
        VM_BASE_GIB
    };
    bytes.div_ceil(1 << 30) + base
}

fn available_vm_memory() -> u64 {
    std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|text| {
            text.lines()
                .find(|line| line.starts_with("MemAvailable:"))
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|kib| kib.parse::<u64>().ok())
        })
        .map_or(u64::MAX, |kib| {
            (kib / (1 << 20)).saturating_sub(VM_HOST_RESERVE_GIB)
        })
}

/// Waits up to `--vm-memory-seconds` for the node's available memory less the
/// host reserve to hold the VM memory the run asks for, so the VM boots with
/// it.
fn memory_room(arguments: &Experiment, run_directory: &Path) {
    let asked = vm_memory(arguments, run_directory);
    let deadline =
        Instant::now() + Duration::from_secs(arguments.vm_memory_seconds);
    while available_vm_memory() < asked && Instant::now() < deadline {
        std::thread::sleep(Duration::from_secs(POLL_SECONDS));
    }
}

/// Boots the VM of the lease through polylogy on `vcpus` processors; the
/// guest role runs inside it.
fn boot(
    arguments: &Experiment,
    run_directory: &Path,
    lease: &Value,
    vcpus: usize,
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
    let busybox = crate::busybox(arguments.node_busybox.as_deref())?;
    copy_file(&busybox, &init_root.join("bin/busybox"))?;
    crate::vm::set_executable(&init_root.join("bin/busybox"))?;
    for applet in ["sh", "mount", "insmod", "mkdir", "ip", "chroot", "poweroff"]
    {
        let link = init_root.join("bin").join(applet);
        if let Err(error) = std::os::unix::fs::symlink("busybox", &link) {
            ::wasm_direct_core::tracing::warn!(
                "failed to link a busybox applet: {error}"
            );
        }
    }
    for module in ["netfs", "9pnet", "9pnet_virtio", "9p"] {
        copy_file(
            &arguments.kernel_inputs.join(format!("modules/{module}.ko")),
            &init_root.join(format!("modules/{module}.ko")),
        )?;
    }
    let run_text = shell_word(&run_directory.display().to_string());
    let runner =
        shell_word(&run_directory.join("runner").display().to_string());
    let node_run = run_directory.strip_prefix("/").map_err(|source| {
        fault("the node run directory must be absolute", source)
    })?;
    let host_root = Path::new("/hostroot").join(node_run);
    let host_fs = shell_word(&host_root.join("fs").display().to_string());
    let host_control =
        shell_word(&host_root.join("control").display().to_string());
    let model = arguments.model.as_ref().map_or_else(String::new, |model| {
        format!(" --model {}", shell_word(&model.display().to_string()))
    });
    let polylogy_root = shell_word(&arguments.polylogy.display().to_string());
    let fs_mount = if arguments.goal.serves_requests() {
        format!(
            "mount -t 9p -o trans=virtio,version=9p2000.L,cache=mmap,msize=262144 fsroot {host_fs}\n"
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
        mount --bind /control {host_control}\nip link set lo up\n\
        if chroot /hostroot {runner} experiment --role guest --run {run_text}{model} --polylogy {polylogy_root}; then echo complete >/control/guest-complete; \
        else echo failed >/control/guest-failed; fi\npoweroff -f\n"
    );
    write_file(&init_root.join("init"), &init)?;
    crate::vm::set_executable(&init_root.join("init"))?;
    let archive = run_directory.join("initramfs.cpio");
    let packed = crate::vm::pack(&init_root)?;
    std::fs::write(&archive, packed)
        .map_err(|source| fault(archive.display(), source))?;
    let kernel = std::fs::read_dir(&arguments.kernel_inputs)
        .map_err(|source| fault(arguments.kernel_inputs.display(), source))?
        .flatten()
        .map(|entry| entry.path())
        .find(|path| {
            path.file_name().is_some_and(|name| {
                name.to_string_lossy().starts_with("vmlinuz-")
            })
        })
        .ok_or_else(|| {
            Fault::new(format!(
                "{}: the kernel inputs carry a vmlinuz-* image",
                arguments.kernel_inputs.display()
            ))
        })?;
    let control = run_directory.join("control");
    // The node runs other VMs as well: the VM takes at most the memory
    // available as it boots less the host reserve.
    let available = available_vm_memory();
    let asked = vm_memory(arguments, run_directory);
    let memory = asked.min(available);
    ::wasm_direct_core::tracing::info!(
        memory,
        asked,
        available,
        "the VM memory in GiB",
    );
    let mut extra = strings(&["-no-reboot", "-virtfs"]);
    extra.push(
        "local,path=/,mount_tag=hostroot,security_model=none,readonly=on,multidevs=remap,id=hostroot"
            .to_owned(),
    );
    extra.push("-virtfs".to_owned());
    extra.push(format!(
        "local,path={},mount_tag=control,security_model=none,id=control",
        control.display()
    ));
    if arguments.goal.serves_requests() {
        extra.push("-virtfs".to_owned());
        extra.push(format!(
            "local,path={},mount_tag=fsroot,security_model=none,id=fsroot",
            run_directory.join("fs").display()
        ));
    }
    // Goal 2 logs one kernel line per PE request: the ring holds a whole
    // shape, and the console prints warnings alone, so the trace stays off
    // the serial line.
    let append = if arguments.goal == Goal::Compiler {
        "console=ttyS0 panic=-1 rdinit=/init loglevel=4 log_buf_len=256M"
    } else {
        "console=ttyS0 panic=-1 rdinit=/init"
    };
    // A held arm's server answers on the node's loopback port.
    let netdev = match arguments.hold {
        Some(port) => {
            format!("user,id=net0,hostfwd=tcp:127.0.0.1:{port}-:{PORT}")
        }
        None => "user,id=net0".to_owned(),
    };
    let spec = json!({
        "vcpus": vcpus,
        "memoryMib": memory.saturating_mul(1024),
        "numa": arguments.vm_numa,
        "kernel": kernel.display().to_string(),
        "initrd": archive.display().to_string(),
        "append": append,
        "netdevs": [netdev],
        "devices": ["virtio-net-pci,netdev=net0"],
        "extra": extra,
    });
    let started = polylogy(
        arguments,
        &json!({"op": "vm", "lease": lease, "spec": spec}),
    )?;
    let pid = started["vm"]["pid"].as_u64().unwrap_or_default();
    let serial = started["vm"]["files"]["serial"].as_str().map(PathBuf::from);
    let deadline = Instant::now() + Duration::from_secs(arguments.vm_seconds);
    while Path::new(&format!("/proc/{pid}")).exists()
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_secs(POLL_SECONDS));
    }
    let stopped =
        polylogy(arguments, &json!({"op": "vm-stop", "lease": lease}));
    // The serial log lands readable, so the local role takes it home.
    if let Some(serial) = serial {
        let log = run_directory.join("vm.log");
        if std::fs::copy(&serial, &log).is_ok()
            && let Err(error) = crate::vm::set_readable(&log)
        {
            ::wasm_direct_core::tracing::warn!(
                "failed to make the VM log readable: {error}"
            );
        }
    }
    ::wasm_direct_core::tracing::info!(
        stopped = stopped.is_ok(),
        "the VM ended",
    );
    if !control.join("guest-complete").exists() {
        return Err(Fault::new(format!(
            "the guest role ended unfinished; {}",
            run_directory.join("vm.log").display()
        )));
    }
    Ok(())
}

// ------------------------------------------------------------------ guest

/// The server-sent events of one streamed completion as they arrive: token
/// ids, log-probability bits and each token's arrival in milliseconds after
/// the request started.
struct Events {
    started: Instant,
    line: Vec<u8>,
    ids: Vec<Value>,
    bits: Vec<String>,
    arrivals: Vec<f64>,
    body: Vec<u8>,
    done: bool,
}

impl Events {
    /// Takes the bytes that arrived, one event per completed line.
    fn feed(&mut self, bytes: &[u8]) {
        let at = self.started.elapsed().as_secs_f64() * 1e3;
        self.body.extend_from_slice(bytes);
        for &byte in bytes {
            if byte == b'\n' {
                let line = core::mem::take(&mut self.line);
                self.event(&line, at);
            } else {
                self.line.push(byte);
            }
        }
    }

    /// One line of the stream: a `data:` event carries token ids and their
    /// log-probabilities, `data: [DONE]` closes the stream.
    fn event(&mut self, line: &[u8], at: f64) {
        let line = String::from_utf8_lossy(line);
        let Some(payload) = line.strip_prefix("data:").map(str::trim) else {
            return;
        };
        if payload == "[DONE]" {
            self.done = true;
            return;
        }
        let Ok(chunk) = serde_json::from_str::<Value>(payload) else {
            return;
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
                self.ids.push(id.clone());
                let value = logprobs
                    .get(index)
                    .and_then(Value::as_f64)
                    .unwrap_or(f64::NAN);
                self.bits.push(format!("{:016x}", value.to_bits()));
                self.arrivals.push(at);
            }
        }
    }
}

/// The words of a text prompt, one per token id.
fn words(ids: &[Value]) -> String {
    ids.iter()
        .map(|id| format!("w{id}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// One request of the plan's endpoint: the generated token ids, the bits of
/// each answer value (a log-probability per generated token, or the
/// embedding or score values), the units it answers (tokens, or one
/// request) and the end-to-end, first-token and mean inter-token times in
/// milliseconds.
fn ask(plan: &Value, prompt: &Value, max_tokens: u64) -> Outcome<Value> {
    let served = plan["served"].as_str().unwrap_or_default();
    let seconds = plan["request_seconds"].as_u64().unwrap_or(900);
    let endpoint = Endpoint::of(plan["endpoint"].as_str().unwrap_or_default())
        .unwrap_or(Endpoint::Completions);
    let port = plan["port"]
        .as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .unwrap_or(PORT);
    let ids = prompt.as_array().cloned().unwrap_or_default();
    let (path, body) = match endpoint {
        Endpoint::Embeddings => {
            ("/v1/embeddings", json!({"model": served, "input": prompt}))
        }
        Endpoint::Score => (
            "/v1/score",
            json!({"model": served, "text_1": words(&ids[..ids.len().min(16)]),
                "text_2": words(&ids)}),
        ),
        Endpoint::Completions => (
            "/v1/completions",
            json!({"model": served, "prompt": prompt, "max_tokens": max_tokens, "temperature": 0,
                "ignore_eos": true, "stream": true, "return_token_ids": true, "logprobs": 1}),
        ),
    };
    let body = body.to_string();
    let started = Instant::now();
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .map_err(|source| fault("server", source))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(seconds)))
        .map_err(|source| fault("server", source))?;
    write!(stream, "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\
        Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).map_err(|source| fault("request", source))?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let read_line = |reader: &mut BufReader<TcpStream>, line: &mut String| {
        line.clear();
        reader
            .read_line(line)
            .map_err(|source| fault("answer", source))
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
    let mut events = Events {
        started,
        line: Vec::new(),
        ids: Vec::new(),
        bits: Vec::new(),
        arrivals: Vec::new(),
        body: Vec::new(),
        done: false,
    };
    if chunked {
        while !events.done {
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
                .map_err(|source| fault("answer chunk", source))?;
            events.feed(&chunk[..size]);
        }
    } else if let Some(length) = length {
        let mut whole = vec![0u8; length];
        reader
            .read_exact(&mut whole)
            .map_err(|source| fault("answer", source))?;
        events.feed(&whole);
        events.feed(b"\n");
    } else {
        while !events.done && read_line(&mut reader, &mut line)? > 0 {
            events.feed(line.as_bytes());
        }
    }
    let e2e = started.elapsed().as_secs_f64() * 1e3;
    let itl = match (events.arrivals.first(), events.arrivals.last()) {
        (Some(first), Some(last)) if events.arrivals.len() > 1 => {
            Some((last - first) / real(events.arrivals.len() - 1))
        }
        _ => None,
    };
    let (bits, units) = if endpoint == Endpoint::Completions {
        (core::mem::take(&mut events.bits), events.ids.len())
    } else {
        let reply = serde_json::from_slice::<Value>(&events.body)
            .unwrap_or(Value::Null);
        let values = reply["data"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|row| {
                row["embedding"]
                    .as_array()
                    .cloned()
                    .unwrap_or_else(|| vec![row["score"].clone()])
            })
            .filter_map(|value| value.as_f64())
            .map(|value| format!("{:016x}", value.to_bits()))
            .collect::<Vec<_>>();
        let units = usize::from(!values.is_empty());
        (values, units)
    };
    let mut answer = json!({"status": status, "ids": events.ids, "bits": bits, "units": units,
        "e2e": e2e, "ttft": events.arrivals.first(), "itl": itl});
    let complete = status.starts_with("HTTP/1.1 2")
        && if endpoint == Endpoint::Completions {
            events.done && u64::try_from(units).ok() == Some(max_tokens)
        } else {
            units > 0
        };
    answer["complete"] = json!(complete);
    if !complete {
        answer["body"] = json!(
            String::from_utf8_lossy(&events.body)
                .chars()
                .take(2000)
                .collect::<String>()
        );
    }
    Ok(answer)
}

fn ready_official(server: &mut Child, deadline: Instant) -> Outcome<()> {
    while Instant::now() < deadline {
        if let Ok(Some(status)) = server.try_wait() {
            return Err(Fault::new(format!("server exited: {status}")));
        }
        if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", PORT)) {
            if let Err(error) = write!(
                stream,
                "GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
            ) {
                ::wasm_direct_core::tracing::warn!(
                    "failed to ask the gateway for its models: {error}"
                );
            }
            let mut answer = String::new();
            if let Err(error) = stream.read_to_string(&mut answer) {
                ::wasm_direct_core::tracing::warn!(
                    "failed to read the gateway answer: {error}"
                );
            }
            if answer.starts_with("HTTP/1.1 200") {
                return Ok(());
            }
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    Err(Fault::new("server startup"))
}

/// Warm-up requests until the gateway's deployment serves: its deploy line
/// names it serving, and on goals 2 and 3 the card session's line stands
/// for the rows of an answered warm-up request; NPU comparisons require the
/// rows on the card.
pub(crate) fn ready_gateway(
    server: &mut Child,
    log: &Path,
    plan: &Value,
    deadline: Instant,
) -> Outcome<Vec<Value>> {
    let mut sent: Vec<Value> = Vec::new();
    let served = plan["served"].as_str().unwrap_or_default();
    let serving = format!("{}{served}{}", SERVING[0], SERVING[1]);
    let (lengths, decodes) =
        (list(plan, "prompt_lengths"), list(plan, "max_tokens"));
    let require_device = matches!(plan["goal"].as_u64(), Some(2 | 3));
    let mut stands = false;
    while Instant::now() < deadline {
        if let Ok(Some(status)) = server.try_wait() {
            return Err(Fault::new(format!(
                "gateway exited during its warm-up: {status}"
            )));
        }
        let text = std::fs::read_to_string(log).unwrap_or_default();
        stands = text.contains(&serving);
        if !stands {
            std::thread::sleep(Duration::from_secs(2));
            continue;
        }
        if !require_device || text.contains(CARD_RUN) {
            return Ok(sent);
        }
        let answered = sent.iter().any(|answer| {
            (answer["status"].as_str())
                .is_some_and(|status| status.starts_with("HTTP/1.1 2"))
        });
        if answered {
            return Err(Fault::new(
                "the NPU comparison requires the rows on the card; the deployment answered with zero card runs",
            ));
        }
        // The warm-up walks every shape with the measured prompts: the
        // card session forms the text of each shape the measured requests
        // take.
        let index = sent.len();
        let length = lengths
            .get(index % lengths.len().max(1))
            .copied()
            .unwrap_or(128);
        let decode = decodes
            .get(index / lengths.len().max(1) % decodes.len().max(1))
            .copied()
            .unwrap_or(16);
        let ordinal = u64::try_from(index).unwrap_or_default();
        match ask(plan, &prompt_ids(plan, length, ordinal), decode) {
            Ok(answer) => {
                let status = answer["status"].as_str().unwrap_or_default();
                let body = answer["body"].as_str().unwrap_or_default();
                if status.starts_with("HTTP/1.1 4")
                    || body.contains("The checkpoint disagrees with the decoder shape it publishes.")
                {
                    return Err(Fault::new(format!(
                        "gateway warm-up: {status}: {}", body.chars().take(2048).collect::<String>()
                    )));
                }
                let ready = status.starts_with("HTTP/1.1 2");
                sent.push(answer);
                if !ready {
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
            Err(error) => {
                sent.push(json!({"error": error.to_string()}));
                std::thread::sleep(Duration::from_secs(1));
            }
        }
    }
    let state = if stands {
        "serves; its warm-up answers stand short of the card session's line"
    } else {
        "registers; its deploy line names it serving nowhere"
    };
    Err(Fault::new(format!(
        "gateway warm-up deadline: the deployment {served} {state}"
    )))
}

/// One closed loop of `concurrency` workers over the ordinals of `range`:
/// the answered rows in ordinal order and the wall time in seconds.
fn closed_loop(
    plan: &Value,
    length: u64,
    decode: u64,
    concurrency: u64,
    range: core::ops::Range<u64>,
) -> Outcome<(Vec<Value>, f64)> {
    let pending = Mutex::new(range);
    let began = Instant::now();
    let worker = || {
        let mut out = Vec::new();
        while let Some(index) =
            pending.lock().ok().and_then(|mut range| range.next())
        {
            let mut answer =
                ask(plan, &prompt_ids(plan, length, index), decode)?;
            answer["prompt"] = json!(length);
            answer["decode"] = json!(decode);
            answer["concurrency"] = json!(concurrency);
            answer["ordinal"] = json!(index);
            out.push(answer);
        }
        Ok::<_, Fault>(out)
    };
    let mut answered = std::thread::scope(|scope| {
        let workers = (0..concurrency.max(1))
            .map(|_| scope.spawn(worker))
            .collect::<Vec<_>>();
        workers
            .into_iter()
            .map(|handle| {
                handle.join().unwrap_or_else(|_| {
                    Err(Fault::new("a request worker stopped"))
                })
            })
            .collect::<Outcome<Vec<_>>>()
    })?
    .into_iter()
    .flatten()
    .collect::<Vec<_>>();
    let wall = began.elapsed().as_secs_f64();
    answered.sort_by_key(|row| row["ordinal"].as_u64());
    Ok((answered, wall))
}

/// What one block measured: the answered rows, the throughput of each
/// concurrency above one, and each shape's module counters and, on a
/// traced plan, its PE work.
type Measured = (Vec<Value>, Vec<Value>, Vec<Value>);

/// Every shape of the plan on the running server: per prompt length,
/// decode length and concurrency the warm-up rounds (`warmup` requests per
/// worker, their numbers left out), then the measured requests, closed
/// loop. Answers the rows, the throughput of each concurrency above one and
/// per shape the own module's transfer and PE counters over its measured
/// requests and, on a traced plan, its PE requests and profile slots.
fn measure(plan: &Value, name: &str) -> Outcome<Measured> {
    let requests = plan["requests"].as_u64().unwrap_or(1).max(1);
    let warmup = plan["warmup"].as_u64().unwrap_or(0);
    let traced = plan["trace"].as_bool().unwrap_or(false);
    let (mut rows, mut throughput, mut work) =
        (Vec::new(), Vec::new(), Vec::new());
    for length in list(plan, "prompt_lengths") {
        let mut ordinal = 0;
        for decode in list(plan, "max_tokens") {
            for concurrency in list(plan, "concurrency") {
                let warm = warmup * concurrency.max(1);
                closed_loop(
                    plan,
                    length,
                    decode,
                    concurrency,
                    ordinal..ordinal + warm,
                )?;
                ordinal += warm;
                if traced {
                    pe_record();
                }
                let before = module_counters();
                let count = if concurrency > 1 {
                    requests.max(2 * concurrency)
                } else {
                    requests
                };
                let (answered, wall) = closed_loop(
                    plan,
                    length,
                    decode,
                    concurrency,
                    ordinal..ordinal + count,
                )?;
                ordinal += count;
                let mut shape = if traced { pe_record() } else { json!({}) };
                if let (Some(before), Some(after)) = (before, module_counters())
                {
                    shape["io"] = after
                        .iter()
                        .map(|(name, value)| {
                            let held = before.get(name).copied().unwrap_or(0);
                            (name.clone(), json!(value.saturating_sub(held)))
                        })
                        .collect::<serde_json::Map<_, _>>()
                        .into();
                }
                shape["prompt"] = json!(length);
                shape["decode"] = json!(decode);
                shape["concurrency"] = json!(concurrency);
                shape["requests"] = json!(answered.len());
                work.push(shape);
                let units = answered
                    .iter()
                    .filter_map(|row| row["units"].as_u64())
                    .sum::<u64>();
                let rate =
                    f64::from(u32::try_from(units).unwrap_or(u32::MAX)) / wall;
                let e2e = answered
                    .iter()
                    .filter_map(|row| row["e2e"].as_f64())
                    .collect::<Vec<_>>();
                ::wasm_direct_core::tracing::info!(
                    arm = name,
                    prompt = length,
                    decode,
                    concurrency,
                    milliseconds = median(&e2e),
                    per_second = rate,
                    "the shape answered",
                );
                if concurrency > 1 {
                    throughput.push(json!({"prompt": length, "decode": decode,
                        "concurrency": concurrency, "per_second": rate}));
                }
                rows.extend(answered);
            }
        }
    }
    Ok((rows, throughput, work))
}

/// The own module's cumulative transfer and PE counters (`io_metrics`:
/// counts, bytes and nanoseconds of host-to-device and device-to-host
/// transfers and of PE requests); absent under the vendor module.
fn module_counters() -> Option<std::collections::BTreeMap<String, u64>> {
    let text = std::fs::read_to_string(format!(
        "/sys/module/{MODULE}/parameters/io_metrics"
    ))
    .ok()?;
    Some(
        text.split_whitespace()
            .filter_map(|pair| pair.split_once('='))
            .filter_map(|(name, value)| {
                value.parse().ok().map(|value| (name.to_owned(), value))
            })
            .collect(),
    )
}

/// The PE work the module recorded since the last call, then cleared: per
/// request opcode the count, summed and median nanoseconds of its PE
/// requests (`pe_trace`), and every PE profile slot with its count and
/// ticks (`pe_profile`).
fn pe_record() -> Value {
    // Reading `pe_profile` prints every slot to the kernel log and clears
    // the slots.
    if let Err(error) = std::fs::read_to_string(format!(
        "/sys/module/{MODULE}/parameters/pe_profile"
    )) {
        ::wasm_direct_core::tracing::warn!(
            "failed to read the PE profile: {error}"
        );
    }
    let log = Command::new("/usr/bin/dmesg")
        .output()
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
        .unwrap_or_default();
    if let Err(error) = Command::new("/usr/bin/dmesg").arg("-C").status() {
        ::wasm_direct_core::tracing::warn!(
            "failed to clear the kernel log: {error}"
        );
    }
    let field = |line: &str, key: &str| {
        line.split_whitespace()
            .find_map(|word| word.strip_prefix(key))
            .map(str::to_owned)
    };
    let mut requests = std::collections::BTreeMap::<String, Vec<f64>>::new();
    let mut profile = Vec::new();
    for line in log.lines() {
        if line.contains("pe_trace ") {
            if let (Some(op), Some(ns)) = (
                field(line, "op="),
                field(line, "ns=").and_then(|ns| ns.parse::<f64>().ok()),
            ) {
                requests.entry(op).or_default().push(ns);
            }
        } else if line.contains("pe_profile ") {
            let number = |key: &str| {
                field(line, key).and_then(|text| text.parse::<u64>().ok())
            };
            if let (Some(chip), Some(slot), Some(count), Some(ticks)) = (
                number("chip="),
                field(line, "slot="),
                number("count="),
                number("ticks="),
            ) {
                profile.push(json!({"chip": chip, "slot": slot, "count": count, "ticks": ticks}));
            }
        }
    }
    let trace = requests
        .into_iter()
        .map(|(op, times)| {
            (
                op,
                json!({"count": times.len(), "sum_ns": times.iter().sum::<f64>(),
                    "median_ns": median(&times)}),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    json!({"trace": trace, "profile": profile})
}

/// A log line without its terminal color sequences.
pub(crate) fn plain(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(char) = chars.next() {
        if char == '\u{1b}' {
            for next in chars.by_ref() {
                if next.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(char);
        }
    }
    out
}

/// The stage each PE profile slot belongs to, and each stage's latest
/// resident call parts, as the gateway's log names them.
fn stage_slots(log: &Path) -> Value {
    let text = std::fs::read_to_string(log).unwrap_or_default();
    let (mut slots, mut parts) =
        (serde_json::Map::new(), serde_json::Map::new());
    for line in text.lines().map(plain) {
        if let Some((head, tail)) = line.split_once(": profile slot ") {
            let mut words = tail.split_whitespace();
            if let (Some(slot), Some("stage")) = (words.next(), words.next()) {
                let name = head.rsplit(": ").next().unwrap_or(head).trim();
                slots.insert(slot.to_owned(), json!(name));
            }
        } else if let Some((_, tail)) =
            line.split_once("Polytime call parts stage=")
            && let Some((stage, rest)) = tail.split_once(' ')
        {
            parts.insert(stage.to_owned(), json!(rest.trim()));
        }
    }
    json!({"slots": slots, "parts": parts, "schedules": crate::plan::schedules(&text)})
}

/// Starts a block's probe command beside the running server.
fn start_probe(
    command: &str,
    server: &Child,
    control: &Path,
    tag: &str,
) -> Outcome<Child> {
    let output = control.join(format!("{tag}-probe.txt"));
    let file = std::fs::File::create(&output)
        .map_err(|source| fault(output.display(), source))?;
    let error = file
        .try_clone()
        .map_err(|source| fault(output.display(), source))?;
    use std::os::unix::process::CommandExt;
    Command::new("/bin/sh")
        .arg("-c")
        .arg(command)
        .env("SERVER_PID", server.id().to_string())
        .process_group(0)
        .stdout(file)
        .stderr(error)
        .spawn()
        .map_err(|source| fault("the block probe", source))
}

/// Interrupts a block's probe so it writes what it gathered, and ends it
/// when it keeps running past `POLL_SECONDS`.
fn stop_probe(mut probe: Child) {
    // The probe leads a process group of its own, so the interrupt
    // reaches the command its shell runs as well.
    if let Err(error) = Command::new("/bin/kill")
        .args(["-INT", "--", &format!("-{}", probe.id())])
        .status()
    {
        ::wasm_direct_core::tracing::warn!(
            "failed to interrupt the probe group: {error}"
        );
    }
    let deadline = Instant::now() + Duration::from_secs(POLL_SECONDS);
    while Instant::now() < deadline {
        if let Ok(Some(_)) = probe.try_wait() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if let Err(error) = probe.kill() {
        ::wasm_direct_core::tracing::warn!("failed to kill the probe: {error}");
    }
    if let Err(error) = probe.wait() {
        ::wasm_direct_core::tracing::warn!(
            "failed to wait for the probe: {error}"
        );
    }
}

/// Holds a serving arm for clients outside the VM: `control/serving` names
/// the port, and the hold lasts until `control/release` appears, the server
/// exits or the VM's time nears its end. A held block measures nothing.
fn hold(
    server: &mut Child,
    control: &Path,
    port: u64,
    plan: &Value,
    started: Instant,
) -> Outcome<Measured> {
    let seconds = plan["vm_seconds"]
        .as_u64()
        .unwrap_or_default()
        .saturating_sub(6 * POLL_SECONDS);
    let deadline = started + Duration::from_secs(seconds);
    write_file(
        &control.join("serving"),
        &format!("127.0.0.1:{port} -> {PORT}\n"),
    )?;
    ::wasm_direct_core::tracing::info!(port, "the arm holds, serving");
    let release = control.join("release");
    while !release.exists() && Instant::now() < deadline {
        if let Ok(Some(status)) = server.try_wait() {
            return Err(Fault::new(format!(
                "the held server exited: {status}"
            )));
        }
        std::thread::sleep(Duration::from_secs(POLL_SECONDS));
    }
    ::wasm_direct_core::tracing::info!(
        released = release.exists(),
        "the hold ends",
    );
    Ok((Vec::new(), Vec::new(), Vec::new()))
}

/// Returns the stopped server's local card leases through their owner.
/// The runner kills the server between arms, ahead of its `Claim::drop`.
fn release_server_leases(
    arguments: &Experiment,
    pid: u32,
    functions: &[String],
) -> Outcome<Value> {
    let leases = polylogy(arguments, &json!({"op": "leases"}))?;
    let mut released = Vec::new();
    for lease in leases.as_array().into_iter().flatten() {
        let devices = lease["devices"].as_array();
        if lease["pid"].as_u64() == Some(u64::from(pid))
            && lease["vm"].is_null()
            && devices.is_some_and(|devices| {
                !devices.is_empty()
                    && devices.iter().all(|device| {
                        device["bdf"].as_str().is_some_and(|bdf| {
                            functions.iter().any(|function| function == bdf)
                        })
                    })
            })
        {
            released.push(polylogy(
                arguments,
                &json!({"op": "release", "lease": lease["id"]}),
            )?);
        }
    }
    Ok(json!(released))
}

/// One block: the arm's module loaded on reset cards, its server started
/// and answering, every shape measured, the server stopped and the module
/// unloaded.
fn block(
    arguments: &Experiment,
    plan: &Value,
    control: &Path,
    functions: &[String],
    tag: &str,
    name: &str,
) -> Outcome<Value> {
    let arm = &plan["arms"][name];
    let mut record = json!({"tag": tag, "arm": name});
    let resets = functions
        .iter()
        .map(|function| json!({"op": "reset", "function": function}))
        .collect::<Vec<_>>();
    record["resets"] = act(arguments, &resets)
        .unwrap_or_else(|failed| json!({"error": failed.to_string()}));
    if let Some(module) = arm["module"].as_str() {
        let mut load = vec![json!({"op": "insmod", "path": module,
            "params": arm["parameters"].as_array().cloned().unwrap_or_default()})];
        load.extend(
            functions
                .iter()
                .map(|function| json!({"op": "probe", "function": function})),
        );
        if let Err(failed) = act(arguments, &load) {
            ::wasm_direct_core::tracing::error!(
                arm = name,
                "the module load failed: {failed}",
            );
            record["error"] = json!(failed.to_string());
            record["unload"] =
                act(arguments, &[json!({"op": "rmmod", "module": MODULE})])
                    .unwrap_or_else(
                        |failed| json!({"error": failed.to_string()}),
                    );
            return Ok(record);
        }
    }
    let command = arm["command"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|word| word.as_str().map(str::to_owned))
        .collect::<Vec<_>>();
    let kept = control.join(format!("{tag}-server.log"));
    let local = plan["local_log"].as_bool().unwrap_or(false);
    let log = match local {
        true => Path::new(LOCAL_LOG_ROOT).join(format!("{tag}-server.log")),
        false => kept.clone(),
    };
    let file = std::fs::File::create(&log)
        .map_err(|source| fault(log.display(), source))?;
    let error = file
        .try_clone()
        .map_err(|source| fault(log.display(), source))?;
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
        .map_err(|source| fault(&command[0], source))?;
    ::wasm_direct_core::tracing::info!(
        block = tag,
        command = command.join(" "),
        "the block starts",
    );
    let started = Instant::now();
    let deadline = started
        + Duration::from_secs(plan["load_seconds"].as_u64().unwrap_or(2400));
    let gateway = arm["kind"] == "gateway";
    let traced = plan["trace"].as_bool().unwrap_or(false);
    let outcome = (|| {
        if gateway {
            record["warmup"] =
                json!(ready_gateway(&mut server, &log, plan, deadline)?);
            // The gateway's lease loads the own module itself: its PE
            // request trace turns on once the module stands.
            if traced
                && let Err(error) = std::fs::write(
                    format!("/sys/module/{MODULE}/parameters/pe_trace"),
                    "1",
                )
            {
                ::wasm_direct_core::tracing::warn!(
                    "failed to turn the PE trace on: {error}"
                );
            }
        } else {
            ready_official(&mut server, deadline)?;
        }
        record["ready_seconds"] = json!(started.elapsed().as_secs_f64());
        ::wasm_direct_core::tracing::info!(block = tag, "the arm serves");
        let probe = plan["probe"]
            .as_str()
            .map(|command| start_probe(command, &server, control, tag))
            .transpose()?;
        let measured = match plan["hold"].as_u64() {
            Some(port) => hold(&mut server, control, port, plan, started),
            None => measure(plan, name),
        };
        if let Some(probe) = probe {
            stop_probe(probe);
        }
        measured
    })();
    match outcome {
        Ok((rows, throughput, work)) => {
            record["rows"] = json!(rows);
            record["throughput"] = json!(throughput);
            record["shapes"] = json!(work);
        }
        Err(error) => {
            ::wasm_direct_core::tracing::error!(
                block = tag,
                "the block failed: {error}",
            );
            record["error"] = json!(error.to_string());
        }
    }
    // Keep completed answers before process and device teardown, which
    // outlasts the block when the device stops answering.
    write_json(&control.join(format!("{tag}.json")), &record)?;
    if let Err(error) = server.kill() {
        ::wasm_direct_core::tracing::warn!(
            "failed to kill the server: {error}"
        );
    }
    if let Err(error) = server.wait() {
        ::wasm_direct_core::tracing::warn!(
            "failed to wait for the server: {error}"
        );
    }
    if local && let Err(error) = std::fs::copy(&log, &kept) {
        ::wasm_direct_core::tracing::warn!(
            "failed to keep the server log: {error}"
        );
    }
    if traced && gateway {
        record["stages"] = stage_slots(&log);
    }
    let dmesg = Command::new("/usr/bin/dmesg")
        .output()
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
        .unwrap_or_default();
    write_file(&control.join(format!("{tag}-dmesg.txt")), &dmesg)?;
    // The loaded module's parameters as the block leaves them, such as the
    // transfer counters a module publishes there.
    let mut parameters = serde_json::Map::new();
    for entry in std::fs::read_dir(format!("/sys/module/{MODULE}/parameters"))
        .into_iter()
        .flatten()
        .flatten()
    {
        if let Ok(text) = std::fs::read_to_string(entry.path()) {
            parameters.insert(
                entry.file_name().to_string_lossy().into_owned(),
                json!(text.trim()),
            );
        }
    }
    record["parameters"] = Value::Object(parameters);
    if let Err(error) = Command::new("/usr/bin/dmesg").arg("-C").status() {
        ::wasm_direct_core::tracing::warn!(
            "failed to clear the kernel log: {error}"
        );
    }
    if gateway {
        record["release"] =
            release_server_leases(arguments, server.id(), functions)?;
    }
    // Every block hands the cards back with the module unloaded: the
    // gateway's lease loads the own module itself.
    record["unload"] =
        act(arguments, &[json!({"op": "rmmod", "module": MODULE})])
            .unwrap_or_else(|failed| json!({"error": failed.to_string()}));
    Ok(record)
}

/// Goal 4: every setup run, then every case's warm-up runs and its measured
/// runs, in order.
fn runs(
    arguments: &Experiment,
    plan: &Value,
    control: &Path,
    functions: &[String],
) -> Outcome<()> {
    let warm = plan["warmup"].as_u64().unwrap_or(0);
    let measured = plan["requests"].as_u64().unwrap_or(1);
    let mut records = Vec::new();
    for (index, setup) in
        plan["setups"].as_array().into_iter().flatten().enumerate()
    {
        let tag = format!("setup-{index}");
        let mut staged = plan.clone();
        staged["command"] = setup["command"].clone();
        let mut record = run_once(
            arguments,
            &staged,
            control,
            functions,
            &tag,
            setup["input"].as_str().unwrap_or_default(),
        )?;
        record["setup"] = setup["work"].clone();
        record["excluded"] = json!(true);
        write_json(&control.join(format!("{tag}.json")), &record)?;
        records.push(record);
    }
    for (case, input) in plan["inputs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .enumerate()
    {
        for index in 0..warm + measured {
            let tag = format!("{case}-{index}");
            let mut record =
                run_once(arguments, plan, control, functions, &tag, input)?;
            record["case"] = json!(case);
            record["excluded"] = json!(index < warm);
            write_json(&control.join(format!("{tag}.json")), &record)?;
            records.push(record);
        }
    }
    write_json(
        &control.join("results.json"),
        &json!({"plan": plan, "runs": records}),
    )
}

/// One run of the work over the cards: the cards reset, the command in a
/// directory of its own that holds the run files, `input` on its standard
/// input. Answers its exit status, wall time, standard output and the
/// objects its store holds as it ends (a store names each object by its
/// content, so equal names across runs stand for equal bytes).
fn run_once(
    arguments: &Experiment,
    plan: &Value,
    control: &Path,
    functions: &[String],
    tag: &str,
    input: &str,
) -> Outcome<Value> {
    let resets = functions
        .iter()
        .map(|function| json!({"op": "reset", "function": function}))
        .collect::<Vec<_>>();
    let mut record = json!({"tag": tag, "input": input});
    record["resets"] = act(arguments, &resets)
        .unwrap_or_else(|failed| json!({"error": failed.to_string()}));
    // The own module serves the cards the work's machines take.
    let mut load =
        vec![json!({"op": "insmod", "path": plan["module"], "params": []})];
    load.extend(
        functions
            .iter()
            .map(|function| json!({"op": "probe", "function": function})),
    );
    record["load"] = act(arguments, &load)
        .unwrap_or_else(|failed| json!({"error": failed.to_string()}));
    let directory = Path::new("/tmp/run").join(tag);
    make_directory(&directory)?;
    for entry in std::fs::read_dir(plan["files"].as_str().unwrap_or_default())
        .into_iter()
        .flatten()
        .flatten()
    {
        copy_file(&entry.path(), &directory.join(entry.file_name()))?;
    }
    let command = plan["command"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|word| word.as_str().map(str::to_owned))
        .collect::<Vec<_>>();
    let program = command
        .first()
        .ok_or_else(|| Fault::new("the run plan names its command"))?;
    let output = control.join(format!("{tag}-stdout.txt"));
    let log = control.join(format!("{tag}-run.log"));
    let mut stdout = std::fs::File::create(&output)
        .map_err(|source| fault(output.display(), source))?;
    let stderr = std::fs::File::create(&log)
        .map_err(|source| fault(log.display(), source))?;
    let started = Instant::now();
    // The work's standard output reaches the control share (9p) through a
    // pipe this role copies: the guest's writes land on a pipe, the one
    // file kind every eDMA write path serves.
    let mut child = Command::new(program)
        .args(&command[1..])
        .current_dir(&directory)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(stderr)
        .spawn()
        .map_err(|source| fault(program, source))?;
    let copying = child.stdout.take().map(|mut piped| {
        std::thread::spawn(move || std::io::copy(&mut piped, &mut stdout))
    });
    if let Some(mut stdin) = child.stdin.take()
        && let Err(error) = stdin.write_all(input.as_bytes())
    {
        ::wasm_direct_core::tracing::warn!(
            "failed to write a command input: {error}"
        );
    }
    ::wasm_direct_core::tracing::info!(
        run = tag,
        command = command.join(" "),
        "the run starts",
    );
    let deadline = started
        + Duration::from_secs(plan["load_seconds"].as_u64().unwrap_or(2400));
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code(),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(200));
            }
            _ => {
                if let Err(error) = child.kill() {
                    ::wasm_direct_core::tracing::warn!(
                        "failed to kill a child process: {error}"
                    );
                }
                break child.wait().ok().and_then(|status| status.code());
            }
        }
    };
    let seconds = started.elapsed().as_secs_f64();
    if let Some(copying) = copying
        && let Err(error) = copying.join()
    {
        ::wasm_direct_core::tracing::warn!(
            "failed to join the copy thread: {error:?}"
        );
    }
    record["seconds"] = json!(seconds);
    record["status"] = json!(status);
    record["stdout"] =
        json!(std::fs::read_to_string(&output).unwrap_or_default());
    let mut objects = std::fs::read_dir(directory.join("objects"))
        .into_iter()
        .flatten()
        .flatten()
        .flat_map(|shard| {
            std::fs::read_dir(shard.path())
                .into_iter()
                .flatten()
                .flatten()
                .map(|object| object.file_name().to_string_lossy().into_owned())
        })
        .collect::<Vec<_>>();
    objects.sort_unstable();
    record["objects"] = json!(objects);
    if let Err(error) = std::fs::remove_dir_all(&directory) {
        ::wasm_direct_core::tracing::warn!(
            "failed to remove a directory: {error}"
        );
    }
    record["unload"] =
        act(arguments, &[json!({"op": "rmmod", "module": MODULE})])
            .unwrap_or_else(|failed| json!({"error": failed.to_string()}));
    ::wasm_direct_core::tracing::info!(
        run = tag,
        status = ?status,
        seconds,
        "the run ended",
    );
    Ok(record)
}

fn guest(arguments: &Experiment) -> Outcome<()> {
    let run_directory = arguments
        .run
        .clone()
        .ok_or_else(|| Fault::new("the guest role names its --run"))?;
    let control = run_directory.join("control");
    let plan = read_json(&control.join("plan.json"))?;
    let functions = cards(arguments, &plan["class"])?;
    if plan["goal"].as_u64() == Some(u64::from(Goal::Run.number())) {
        return runs(arguments, &plan, &control, &functions);
    }
    let warm = plan["warmup_blocks"]
        .as_u64()
        .and_then(|count| usize::try_from(count).ok())
        .unwrap_or(0);
    let mut blocks = Vec::new();
    for (index, name) in plan["blocks"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .enumerate()
    {
        let tag = format!("{index}-{name}");
        let mut record =
            block(arguments, &plan, &control, &functions, &tag, name)?;
        record["excluded"] = json!(index < warm);
        write_json(&control.join(format!("{tag}.json")), &record)?;
        let stopped = record.get("error").is_some();
        blocks.push(record);
        // A failed experimental arm still leaves the official arm its
        // turn after unloading. A resident module keeps the remaining
        // arms out of a device state the previous block still owns.
        if stopped && Path::new(&format!("/sys/module/{MODULE}")).exists() {
            break;
        }
    }
    let comparison = compare(&plan, &blocks[warm.min(blocks.len())..]);
    // A pooling answer keeps the bits of its first values in the results;
    // the comparison read every value.
    if Endpoint::of(plan["endpoint"].as_str().unwrap_or_default())
        != Some(Endpoint::Completions)
    {
        for row in blocks
            .iter_mut()
            .filter_map(|block| block["rows"].as_array_mut())
            .flatten()
        {
            if let Some(bits) = row["bits"].as_array_mut() {
                let values = bits.len();
                bits.truncate(32);
                row["values"] = json!(values);
            }
        }
    }
    ::wasm_direct_core::tracing::info!(
        parity = %comparison["parity"],
        "the comparison stands",
    );
    write_json(
        &control.join("results.json"),
        &json!({"plan": plan, "blocks": blocks, "comparison": comparison}),
    )
}

// ------------------------------------------------------------- statistics

fn mean(values: &[f64]) -> f64 {
    values.iter().sum::<f64>() / real(values.len().max(1))
}

fn median(values: &[f64]) -> f64 {
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    sorted.get(sorted.len() / 2).copied().unwrap_or(f64::NAN)
}

/// The variance of the mean of serial values: the sample variance over the
/// count, at least the Bartlett estimate over `LAGS` lags.
fn mean_variance(values: &[f64]) -> f64 {
    let count = values.len();
    let center = mean(values);
    let centered = values
        .iter()
        .map(|value| value - center)
        .collect::<Vec<_>>();
    let squares = centered.iter().map(|value| value * value).sum::<f64>();
    let mut estimate = squares / real(count);
    for lag in 1..=LAGS.min(count.saturating_sub(1)) {
        let covariance = (lag..count)
            .map(|index| centered[index] * centered[index - lag])
            .sum::<f64>()
            / real(count);
        estimate += 2.0 * (1.0 - real(lag) / real(LAGS + 1)) * covariance;
    }
    (squares / real(count.saturating_sub(1).max(1))).max(estimate) / real(count)
}

/// The two-sided 95% quantile of Student's t with `df` degrees of freedom:
/// the Cornish-Fisher expansion around the normal quantile.
fn critical_t(df: f64) -> f64 {
    let z = NORMAL_95;
    let (z3, z5, z7, z9) = (z.powi(3), z.powi(5), z.powi(7), z.powi(9));
    z + (z3 + z) / 4.0 / df
        + (5.0 * z5 + 16.0 * z3 + 3.0 * z) / 96.0 / df.powi(2)
        + (3.0 * z7 + 19.0 * z5 + 17.0 * z3 - 15.0 * z) / 384.0 / df.powi(3)
        + (79.0 * z9 + 776.0 * z7 + 1482.0 * z5 - 1920.0 * z3 - 945.0 * z)
            / 92160.0
            / df.powi(4)
}

/// The variance of the mean of independent values: the sample variance
/// over the count.
fn plain_variance(values: &[f64]) -> f64 {
    let count = values.len();
    let center = mean(values);
    values
        .iter()
        .map(|value| (value - center).powi(2))
        .sum::<f64>()
        / real(count.saturating_sub(1).max(1))
        / real(count.max(1))
}

/// The geometric mean of positive values.
fn geometric(values: &[f64]) -> f64 {
    mean(&values.iter().map(|value| value.ln()).collect::<Vec<_>>()).exp()
}

/// The arm's geometric mean over the baseline's with its 95% interval
/// (Welch t on the logarithms). A time reads better below one, a rate
/// (`rate`) above one. `serial` values come in sequence from one server,
/// so each mean's variance takes at least its Bartlett estimate; other
/// values stand independent.
fn ratio(ours: &[f64], base: &[f64], rate: bool, serial: bool) -> Value {
    if ours.len() < 2 || base.len() < 2 {
        return Value::Null;
    }
    let logs = |values: &[f64]| {
        values.iter().map(|value| value.ln()).collect::<Vec<_>>()
    };
    let (x, y) = (logs(ours), logs(base));
    let variance = if serial {
        mean_variance
    } else {
        plain_variance
    };
    let (vx, vy) = (variance(&x), variance(&y));
    let center = mean(&x) - mean(&y);
    let (low, high, df) = if vx + vy > 0.0 {
        let df = (vx + vy).powi(2)
            / (vx * vx / real(x.len() - 1) + vy * vy / real(y.len() - 1));
        let radius = critical_t(df) * (vx + vy).sqrt();
        ((center - radius).exp(), (center + radius).exp(), Some(df))
    } else {
        (center.exp(), center.exp(), None)
    };
    let verdict = match (rate, low > 1.0, high < 1.0) {
        (true, true, _) | (false, _, true) => "better",
        (true, _, _) if high >= 1.0 => "equal",
        (false, _, _) if low <= 1.0 => "equal",
        _ => "worse",
    };
    json!({"ratio": center.exp(), "ci95": [low, high], "df": df,
        "n": [x.len(), y.len()], "verdict": verdict})
}

/// The PE work of one shape: per arm each block's PE nanoseconds per
/// request and their ratio (block geometric means, ours over official), the
/// PE requests per opcode, and each of our stages' calls and mean PE time
/// from the profile slot its compile names.
fn pe_cell(blocks: &[Value], current: (u64, u64, u64), ours: &str) -> Value {
    let entries = |arm: &str| {
        blocks
            .iter()
            .filter(|block| block["arm"] == arm)
            .flat_map(|block| {
                block["shapes"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|entry| {
                        (
                            entry["prompt"].as_u64().unwrap_or_default(),
                            entry["decode"].as_u64().unwrap_or_default(),
                            entry["concurrency"].as_u64().unwrap_or_default(),
                        ) == current
                    })
                    .map(|entry| (block, entry.clone()))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>()
    };
    let per_request = |arm: &str| {
        entries(arm)
            .iter()
            .filter_map(|(_, entry)| {
                let requests = entry["requests"].as_u64()?;
                let sum = entry["trace"]
                    .as_object()?
                    .values()
                    .filter_map(|op| op["sum_ns"].as_f64())
                    .sum::<f64>();
                (requests > 0 && sum > 0.0).then(|| sum / real_u64(requests))
            })
            .collect::<Vec<_>>()
    };
    let tasks = |arm: &str| {
        let mut summed =
            std::collections::BTreeMap::<String, (f64, f64, Vec<f64>)>::new();
        for (_, entry) in entries(arm) {
            for (op, times) in entry["trace"].as_object().into_iter().flatten()
            {
                let held = summed.entry(op.clone()).or_default();
                held.0 += times["count"].as_f64().unwrap_or_default();
                held.1 += times["sum_ns"].as_f64().unwrap_or_default();
                held.2.extend(times["median_ns"].as_f64());
            }
        }
        summed
            .into_iter()
            .map(|(op, (count, sum, medians))| {
                (
                    op,
                    json!({"count": count, "mean_ns": sum / count.max(1.0),
                    "median_ns": median(&medians)}),
                )
            })
            .collect::<serde_json::Map<_, _>>()
    };
    let mut stages = std::collections::BTreeMap::<String, (u64, u64)>::new();
    for (block, entry) in entries(ours) {
        for slot in entry["profile"].as_array().into_iter().flatten() {
            let named = slot["slot"]
                .as_str()
                .and_then(|slot| block["stages"]["slots"][slot].as_str())
                .unwrap_or("unnamed")
                .to_owned();
            let held = stages.entry(named).or_default();
            held.0 += slot["count"].as_u64().unwrap_or_default();
            held.1 += slot["ticks"].as_u64().unwrap_or_default();
        }
    }
    let stages = stages
        .into_iter()
        .map(|(name, (count, ticks))| {
            (name, json!({"calls": count,
                "mean_ns": real_u64(ticks.saturating_mul(TICK_NS)) / real_u64(count.max(1))}))
        })
        .collect::<serde_json::Map<_, _>>();
    json!({"per_request_ns": ratio(&per_request(ours), &per_request("official"), false, false),
        "median_per_request_ns": {ours: median(&per_request(ours)), "official": median(&per_request("official"))},
        "official_tasks": tasks("official"), "our_tasks": tasks(ours), "stages": stages})
}

/// A 64-bit count as a real number, from its two 32-bit halves.
fn real_u64(count: u64) -> f64 {
    let half = |value: u64| f64::from(u32::try_from(value).unwrap_or(u32::MAX));
    half(count >> 32) * 4_294_967_296.0 + half(count & 0xffff_ffff)
}

/// Per shape and concurrency: the arm's times and throughput over the
/// official ones, and the answers the arm shares with the first official
/// block.
fn compare(plan: &Value, blocks: &[Value]) -> Value {
    let ours = plan["ours"].as_str().unwrap_or_default();
    let rows = |arm: &str| {
        blocks
            .iter()
            .filter(|block| block["arm"] == arm)
            .flat_map(|block| {
                block["rows"].as_array().cloned().unwrap_or_default()
            })
            .collect::<Vec<_>>()
    };
    let (official_rows, our_rows) = (rows("official"), rows(ours));
    let shape = |row: &Value| {
        (
            row["prompt"].as_u64().unwrap_or_default(),
            row["decode"].as_u64().unwrap_or_default(),
            row["concurrency"].as_u64().unwrap_or_default(),
        )
    };
    let mut shapes = our_rows
        .iter()
        .chain(&official_rows)
        .map(shape)
        .collect::<Vec<_>>();
    shapes.sort_unstable();
    shapes.dedup();
    let first = blocks
        .iter()
        .find(|block| block["arm"] == "official")
        .and_then(|block| block["rows"].as_array().cloned())
        .unwrap_or_default();
    let mut performance_parity = !shapes.is_empty();
    let mut output_equal = !shapes.is_empty();
    let mut cells = Vec::new();
    for current in shapes {
        let pick = |list: &[Value]| {
            list.iter()
                .filter(|row| shape(row) == current)
                .cloned()
                .collect::<Vec<_>>()
        };
        let (mine, theirs) = (pick(&our_rows), pick(&official_rows));
        let metric = |list: &[Value], key: &str| {
            list.iter()
                .filter_map(|row| row[key].as_f64())
                .filter(|value| *value > 0.0)
                .collect::<Vec<_>>()
        };
        let mut cell = json!({"prompt": current.0, "decode": current.1, "concurrency": current.2});
        // Every block restarts the serve, so a block's own level is one
        // sample: the verdict reads the blocks' geometric means, and the
        // requests' own interval stands beside it.
        let levels = |arm: &str, key: &str| {
            blocks
                .iter()
                .filter(|block| block["arm"] == arm)
                .map(|block| {
                    metric(
                        &pick(
                            block["rows"]
                                .as_array()
                                .map_or(&[][..], Vec::as_slice),
                        ),
                        key,
                    )
                })
                .filter(|values| !values.is_empty())
                .map(|values| geometric(&values))
                .collect::<Vec<_>>()
        };
        for key in ["e2e", "ttft", "itl"] {
            cell[key] = ratio(
                &levels(ours, key),
                &levels("official", key),
                false,
                false,
            );
            cell["requests"][key] =
                ratio(&metric(&mine, key), &metric(&theirs, key), false, true);
            cell["median"][key] = json!({ours: median(&metric(&mine, key)),
                "official": median(&metric(&theirs, key))});
        }
        let (mut ids, mut bits) = (0, 0);
        for row in &mine {
            let Some(reference) = first.iter().find(|other| {
                shape(other) == current && other["ordinal"] == row["ordinal"]
            }) else {
                continue;
            };
            ids += usize::from(row["ids"] == reference["ids"]);
            bits += usize::from(row["bits"] == reference["bits"]);
        }
        cell["ids_equal"] = json!([ids, mine.len()]);
        cell["bits_equal"] = json!([bits, mine.len()]);
        let complete = !mine.is_empty()
            && !theirs.is_empty()
            && mine
                .iter()
                .chain(&theirs)
                .all(|row| row["complete"] == true);
        cell["complete"] = json!(complete);
        cell["output_equal"] =
            json!(complete && ids == mine.len() && bits == mine.len());
        cell["performance_eligible"] = cell["output_equal"].clone();
        output_equal &= cell["output_equal"] == true;
        let key = if current.2 > 1 {
            let rates = |arm: &str| {
                blocks
                    .iter()
                    .filter(|block| block["arm"] == arm)
                    .flat_map(|block| {
                        block["throughput"]
                            .as_array()
                            .cloned()
                            .unwrap_or_default()
                    })
                    .filter(|entry| {
                        (
                            entry["prompt"].as_u64().unwrap_or_default(),
                            entry["decode"].as_u64().unwrap_or_default(),
                            entry["concurrency"].as_u64().unwrap_or_default(),
                        ) == current
                    })
                    .filter_map(|entry| entry["per_second"].as_f64())
                    .collect::<Vec<_>>()
            };
            cell["throughput"] =
                ratio(&rates(ours), &rates("official"), true, false);
            "throughput"
        } else {
            "e2e"
        };
        performance_parity &= cell["performance_eligible"] == true
            && matches!(
                cell[key]["verdict"].as_str(),
                Some("equal" | "better")
            );
        if plan["trace"].as_bool().unwrap_or(false) {
            cell["pe"] = pe_cell(blocks, current, ours);
        }
        cells.push(cell);
    }
    json!({"ours": ours, "baseline": "official", "cells": cells,
        "parity": output_equal && performance_parity,
        "output_equal": output_equal, "performance_parity": performance_parity,
        "method": "verdict: ratio of the arms' block geometric means, Welch t on their logarithms, 95%; requests: Welch t on request logarithms, Bartlett lag-5 variance floor"})
}
