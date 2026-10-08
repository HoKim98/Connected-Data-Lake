//! The Connectable-to-Connected placement experiment: a data holder, a
//! gateway and a client exchange one dataset over TCP under every placement
//! and operation condition, and each trial records its byte counters, its
//! SHA-256 identities and its timing.

mod consts;

use std::{
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, BufWriter, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use sha2::{Digest, Sha256};

use self::consts::{
    ACK_MAGIC, CLIENT_MAGIC, DEFAULT_ACCEPT_DEADLINE_SECONDS,
    DEFAULT_CHUNK_BYTES, DEFAULT_CONNECT_TIMEOUT_SECONDS, DEFAULT_ERROR_EVERY,
    DEFAULT_NODE_LABEL, DEFAULT_PAYLOAD_BYTES, DEFAULT_SOCKET_TIMEOUT_SECONDS,
    DEFAULT_TRIALS, DEMO_DIRECTORY_ATTEMPTS, DEMO_RECORDS, HOLDER_MAGIC,
    LETTERS, MAX_CHUNK_BYTES, MAX_LINE_BYTES, MAX_STRING_BYTES,
    PROTOCOL_VERSION, RESPONSE_MAGIC, SCHEMA, TERMINAL_MAGIC,
};

/// Result of one experiment step, its error a message.
type AppResult<T> = Result<T, String>;

/// Runs the selected command and reports its failure.
fn main() {
    if let Err(error) = run() {
        ::wasm_direct_core::tracing::warn!(
            "connectable-connected-experiment: {error}"
        );
        ::std::process::exit(1);
    }
}

fn run() -> AppResult<()> {
    let arguments = <Arguments as ::clap::Parser>::parse();

    // Print every event to the terminal
    #[cfg(feature = "tracing")]
    ::wasm_direct_core::edma::EDMABuilder::observe(
        arguments.runtime.edma.openark,
    );

    match arguments.command {
        Some(command) => run_command(command),
        None => run_demo(arguments.data_root, arguments.target_dir),
    }
}

/// Creates a fresh directory for the built-in demo under `data_root`, or
/// under `examples` inside the Cargo target directory when `data_root` is
/// omitted; a relative `target_dir` resolves against the repository root,
/// and an omitted one names the repository's `target` directory.
fn demo_directory(
    data_root: Option<PathBuf>,
    target_dir: Option<PathBuf>,
) -> AppResult<PathBuf> {
    let root = data_root.unwrap_or_else(|| {
        let repository = wasm_direct_example_base::repository();
        match target_dir {
            Some(path) if path.is_absolute() => path,
            Some(path) => repository.join(path),
            None => repository.join("target"),
        }
        .join("examples")
    });
    fs::create_dir_all(&root).map_err(|error| error.to_string())?;
    for index in 0..DEMO_DIRECTORY_ATTEMPTS {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = root.join(format!(
            "connectable-connected-{}-{stamp}-{index}",
            ::std::process::id()
        ));
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(error)
                if error.kind() == ::std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.to_string()),
        }
    }
    Err("every demo directory name is taken".to_owned())
}

/// Runs the built-in demo in a fresh work directory: a generated dataset
/// of 100 records and one loopback campaign trial over it.
fn run_demo(
    data_root: Option<PathBuf>,
    target_dir: Option<PathBuf>,
) -> AppResult<()> {
    let root = demo_directory(data_root, target_dir)?;
    let input = root.join("input.log");
    command_generate(GenerateArguments {
        output: input.clone(),
        records: DEMO_RECORDS,
        error_every: DEFAULT_ERROR_EVERY,
        payload_bytes: DEFAULT_PAYLOAD_BYTES,
    })?;
    command_campaign(CampaignArguments {
        dataset: input,
        output_dir: root.join("output"),
        trials: DEFAULT_TRIALS,
        chunk_bytes: DEFAULT_CHUNK_BYTES,
        node_label: DEFAULT_NODE_LABEL.to_owned(),
        timeouts: Timeouts::default(),
    })
}

/// Runs one step of the experiment.
fn run_command(command: Command) -> AppResult<()> {
    match command {
        Command::Generate(arguments) => command_generate(arguments),
        Command::Manifest(arguments) => command_manifest(arguments),
        Command::ResultManifest(arguments) => {
            command_result_manifest(arguments)
        }
        Command::Schedule(arguments) => command_schedule(arguments),
        Command::Holder(arguments) => command_holder(arguments),
        Command::Gateway(arguments) => command_gateway(arguments),
        Command::Client(arguments) => command_client(arguments),
        Command::Campaign(arguments) => command_campaign(arguments),
    }
}

/// Runs one step of the Connectable-to-Connected placement experiment; an
/// omitted command generates a dataset and runs one loopback campaign over
/// it.
#[derive(Debug, ::clap::Parser)]
#[command(version, about, long_about = None)]
struct Arguments {
    /// The step to run.
    #[command(subcommand)]
    command: Option<Command>,

    /// The directory the built-in demo creates its work directory in; an
    /// omitted one names `examples` inside the Cargo target directory.
    #[arg(long, env = "EXAMPLE_DATA_ROOT", value_name = "PATH")]
    data_root: Option<PathBuf>,

    /// The Cargo target directory; a relative path resolves against the
    /// repository root, and an omitted one names the repository's `target`
    /// directory.
    #[arg(long, env = "CARGO_TARGET_DIR", value_name = "PATH")]
    target_dir: Option<PathBuf>,

    /// The log level and export of every event the experiment records.
    #[cfg(feature = "tracing")]
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

/// One step of the experiment.
#[derive(Clone, Debug, ::clap::Subcommand)]
enum Command {
    /// Writes a generated log dataset and prints its identity.
    Generate(GenerateArguments),
    /// Prints the byte count and the SHA-256 of a dataset.
    Manifest(ManifestArguments),
    /// Prints the byte count and the SHA-256 of the `ERROR` lines of a
    /// dataset.
    ResultManifest(ManifestArguments),
    /// Writes the randomized crossover schedule of every condition.
    Schedule(ScheduleArguments),
    /// Serves the dataset to one gateway.
    Holder(HolderArguments),
    /// Serves one client from a local dataset or a remote data holder.
    Gateway(GatewayArguments),
    /// Runs one trial against a gateway and records it.
    Client(ClientArguments),
    /// Runs every condition over loopback TCP and records each trial.
    Campaign(CampaignArguments),
}

/// Options of the `generate` command.
#[derive(Clone, Debug, ::clap::Args)]
struct GenerateArguments {
    /// The dataset file the command creates.
    #[arg(long, value_name = "PATH")]
    output: PathBuf,

    /// Records the dataset carries.
    #[arg(
        long,
        default_value_t = 4096,
        value_name = "N",
        value_parser = parse_positive::<usize>
    )]
    records: usize,

    /// Every `N`th record, from the first on, carries the `ERROR` level.
    #[arg(
        long,
        default_value_t = DEFAULT_ERROR_EVERY,
        value_name = "N",
        value_parser = parse_positive::<usize>
    )]
    error_every: usize,

    /// Payload letters one record carries.
    #[arg(
        long,
        default_value_t = DEFAULT_PAYLOAD_BYTES,
        value_name = "N",
        value_parser = parse_positive::<usize>
    )]
    payload_bytes: usize,
}

/// Options of the `manifest` and `result-manifest` commands.
#[derive(Clone, Debug, ::clap::Args)]
struct ManifestArguments {
    /// The dataset the command identifies.
    #[arg(long, value_name = "PATH")]
    dataset: PathBuf,

    /// Bytes of one read.
    #[arg(
        long,
        default_value_t = DEFAULT_CHUNK_BYTES,
        value_name = "N",
        value_parser = parse_chunk_bytes
    )]
    chunk_bytes: usize,
}

/// Options of the `schedule` command.
#[derive(Clone, Debug, ::clap::Args)]
struct ScheduleArguments {
    /// SHA-256 of the input dataset, in hexadecimal.
    #[arg(long, value_name = "HEX", value_parser = parse_sha256)]
    input_sha256: [u8; 32],

    /// SHA-256 of the experiment artifact, in hexadecimal.
    #[arg(long, value_name = "HEX", value_parser = parse_sha256)]
    artifact_sha256: [u8; 32],

    /// The schedule file the command creates.
    #[arg(long, value_name = "PATH")]
    output: PathBuf,

    /// Blocks the schedule carries, each one holding every condition once.
    #[arg(
        long,
        default_value_t = 10,
        value_name = "N",
        value_parser = parse_positive::<usize>
    )]
    blocks: usize,
}

/// Options of the `holder` command.
#[derive(Clone, Debug, ::clap::Args)]
struct HolderArguments {
    /// The exact endpoint the data holder listens on.
    #[arg(long, value_name = "ADDR")]
    listen: String,

    /// The dataset the data holder serves.
    #[arg(long, value_name = "PATH")]
    dataset: PathBuf,

    #[command(flatten)]
    role: RoleArguments,
}

/// Options of the `gateway` command.
#[derive(Clone, Debug, ::clap::Args)]
struct GatewayArguments {
    /// The exact endpoint the gateway listens on.
    #[arg(long, value_name = "ADDR")]
    listen: String,

    /// Where the data sits relative to the gateway.
    #[arg(long, value_enum)]
    placement: Placement,

    /// Where the operation runs.
    #[arg(long, value_enum)]
    operation: Operation,

    /// The dataset a co-located gateway reads.
    #[arg(
        long,
        conflicts_with = "holder",
        required_if_eq("placement", "co-located"),
        value_name = "PATH"
    )]
    dataset: Option<PathBuf>,

    /// The data holder endpoint a remote gateway dials.
    #[arg(long, required_if_eq("placement", "remote"), value_name = "ADDR")]
    holder: Option<String>,

    #[command(flatten)]
    role: RoleArguments,
}

/// Options of the `client` command.
#[derive(Clone, Debug, ::clap::Args)]
struct ClientArguments {
    /// The exact gateway endpoint the client dials.
    #[arg(long, value_name = "ADDR")]
    gateway: String,

    /// Where the data sits relative to the gateway.
    #[arg(long, value_enum)]
    placement: Placement,

    /// Where the operation runs.
    #[arg(long, value_enum)]
    operation: Operation,

    /// Bytes of the `ERROR` lines of the dataset.
    #[arg(long, value_name = "N", value_parser = parse_canonical::<u64>)]
    expected_result_bytes: u64,

    /// SHA-256 of the `ERROR` lines of the dataset, in hexadecimal.
    #[arg(long, value_name = "HEX", value_parser = parse_sha256)]
    expected_result_sha256: [u8; 32],

    /// The directory the trial records land in.
    #[arg(long, value_name = "PATH")]
    output_dir: PathBuf,

    /// Schedule block of the trial.
    #[arg(
        long,
        default_value_t = 0,
        value_name = "N",
        value_parser = parse_canonical::<usize>
    )]
    block: usize,

    /// Index of the trial.
    #[arg(
        long,
        default_value_t = 0,
        value_name = "N",
        value_parser = parse_canonical::<usize>
    )]
    trial: usize,

    /// Position of the trial inside its schedule block.
    #[arg(
        long,
        default_value_t = 0,
        value_name = "N",
        value_parser = parse_canonical::<usize>
    )]
    randomized_position: usize,

    #[command(flatten)]
    role: RoleArguments,
}

/// Options of the `campaign` command.
#[derive(Clone, Debug, ::clap::Args)]
struct CampaignArguments {
    /// The dataset every trial transfers.
    #[arg(long, value_name = "PATH")]
    dataset: PathBuf,

    /// The directory the trial records land in.
    #[arg(long, value_name = "PATH")]
    output_dir: PathBuf,

    /// Blocks the campaign runs, each one holding every condition once.
    #[arg(
        long,
        default_value_t = DEFAULT_TRIALS,
        value_name = "N",
        value_parser = parse_positive::<usize>
    )]
    trials: usize,

    /// Bytes of one transfer frame.
    #[arg(
        long,
        default_value_t = DEFAULT_CHUNK_BYTES,
        value_name = "N",
        value_parser = parse_chunk_bytes
    )]
    chunk_bytes: usize,

    /// Label prefix of the loopback nodes.
    #[arg(long, default_value = DEFAULT_NODE_LABEL, value_name = "LABEL")]
    node_label: String,

    #[command(flatten)]
    timeouts: Timeouts,
}

/// Options every TCP role (data holder, gateway, client) carries.
#[derive(Clone, Debug, ::clap::Args)]
struct RoleArguments {
    /// Bytes of the dataset.
    #[arg(long, value_name = "N", value_parser = parse_canonical::<u64>)]
    expected_bytes: u64,

    /// SHA-256 of the dataset, in hexadecimal.
    #[arg(long, value_name = "HEX", value_parser = parse_sha256)]
    expected_sha256: [u8; 32],

    /// SHA-256 of the physical placement manifest, in hexadecimal.
    #[arg(long, value_name = "HEX", value_parser = parse_sha256)]
    physical_manifest_sha256: [u8; 32],

    /// Session the trial belongs to.
    #[arg(long, value_name = "ID")]
    session: String,

    /// Label of this node.
    #[arg(long, value_name = "LABEL")]
    node_label: String,

    /// Bytes of one transfer frame.
    #[arg(
        long,
        default_value_t = DEFAULT_CHUNK_BYTES,
        value_name = "N",
        value_parser = parse_chunk_bytes
    )]
    chunk_bytes: usize,

    #[command(flatten)]
    timeouts: Timeouts,
}

impl RoleArguments {
    /// Answers the dataset identity the role expects.
    const fn expected(&self) -> DatasetIdentity {
        DatasetIdentity {
            bytes: self.expected_bytes,
            sha256: self.expected_sha256,
        }
    }

    /// Validates the session and answers the identity of this node.
    fn node(&self) -> AppResult<NodeIdentity> {
        validate_text(&self.session, "session")?;
        NodeIdentity::local(self.node_label.clone())
    }
}

/// Parses `value` as a canonical non-negative integer: digits alone,
/// without a sign or a leading zero.
fn parse_canonical<T>(value: &str) -> AppResult<T>
where
    T: ::std::str::FromStr,
{
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err("requires a canonical non-negative integer".to_owned());
    }
    value
        .parse()
        .map_err(|_| "exceeds its integer width".to_owned())
}

/// Parses `value` as a canonical positive integer.
fn parse_positive<T>(value: &str) -> AppResult<T>
where
    T: Default + PartialEq + ::std::str::FromStr,
{
    let parsed = parse_canonical(value)?;
    if parsed == T::default() {
        return Err("must be positive".to_owned());
    }
    Ok(parsed)
}

/// Parses `value` as the bytes of one transfer frame: a canonical positive
/// integer up to `MAX_CHUNK_BYTES`.
fn parse_chunk_bytes(value: &str) -> AppResult<usize> {
    let parsed = parse_positive(value)?;
    if parsed > MAX_CHUNK_BYTES {
        return Err(format!("exceeds {MAX_CHUNK_BYTES} bytes"));
    }
    Ok(parsed)
}

/// Parses `value` as a SHA-256 in hexadecimal.
fn parse_sha256(value: &str) -> AppResult<[u8; 32]> {
    let mut sha256 = [0u8; 32];
    ::hex::decode_to_slice(value, &mut sha256)
        .map_err(|_| "requires exactly 64 hexadecimal characters".to_owned())?;
    Ok(sha256)
}

/// Wall-clock guards for the three TCP roles. A slow fabric, a large dataset
/// or a hand-started peer moves every one of them, so the three options
/// carry them: the `DEFAULT_*` constants hold this program's declared
/// defaults, and `environment.txt` records the values the run used.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ::clap::Args)]
struct Timeouts {
    /// Seconds a socket read or write waits.
    #[arg(
        long = "socket-timeout-seconds",
        default_value_t = DEFAULT_SOCKET_TIMEOUT_SECONDS,
        value_name = "N",
        value_parser = parse_positive::<u64>
    )]
    socket_seconds: u64,

    /// Seconds a role waits to connect.
    #[arg(
        long = "connect-timeout-seconds",
        default_value_t = DEFAULT_CONNECT_TIMEOUT_SECONDS,
        value_name = "N",
        value_parser = parse_positive::<u64>
    )]
    connect_seconds: u64,

    /// Seconds a role waits for its peer to connect.
    #[arg(
        long = "accept-deadline-seconds",
        default_value_t = DEFAULT_ACCEPT_DEADLINE_SECONDS,
        value_name = "N",
        value_parser = parse_positive::<u64>
    )]
    accept_seconds: u64,
}

impl Default for Timeouts {
    /// Answers the declared default of every wait.
    fn default() -> Self {
        Self {
            socket_seconds: DEFAULT_SOCKET_TIMEOUT_SECONDS,
            connect_seconds: DEFAULT_CONNECT_TIMEOUT_SECONDS,
            accept_seconds: DEFAULT_ACCEPT_DEADLINE_SECONDS,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ::clap::ValueEnum)]
enum Placement {
    CoLocated,
    Remote,
}

impl Placement {
    fn as_str(self) -> &'static str {
        match self {
            Self::CoLocated => "co-located",
            Self::Remote => "remote",
        }
    }

    fn code(self) -> u8 {
        match self {
            Self::CoLocated => 1,
            Self::Remote => 2,
        }
    }

    fn from_code(code: u8) -> AppResult<Self> {
        match code {
            1 => Ok(Self::CoLocated),
            2 => Ok(Self::Remote),
            _ => Err(format!("invalid placement code {code}")),
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ::clap::ValueEnum)]
enum Operation {
    ClientExecution,
    GatewayExecution,
}

impl Operation {
    fn as_str(self) -> &'static str {
        match self {
            Self::ClientExecution => "client-execution",
            Self::GatewayExecution => "gateway-execution",
        }
    }

    fn code(self) -> u8 {
        match self {
            Self::ClientExecution => 1,
            Self::GatewayExecution => 2,
        }
    }

    fn from_code(code: u8) -> AppResult<Self> {
        match code {
            1 => Ok(Self::ClientExecution),
            2 => Ok(Self::GatewayExecution),
            _ => Err(format!("invalid operation code {code}")),
        }
    }
}

fn condition_name(operation: Operation, placement: Placement) -> String {
    format!("{}--{}", operation.as_str(), placement.as_str())
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Predicate {
    True,
    False,
    Indeterminate,
}

impl Predicate {
    fn as_str(self) -> &'static str {
        match self {
            Self::True => "true",
            Self::False => "false",
            Self::Indeterminate => "indeterminate",
        }
    }
}

fn evaluate_in_storage_node_predicate(
    diagnostic_only: bool,
    placement: Placement,
    operation: Operation,
    data_execution_same_physical_node: bool,
    additional_storage_hop: bool,
    evidence_complete: bool,
) -> Predicate {
    if diagnostic_only {
        Predicate::Indeterminate
    } else if placement == Placement::CoLocated && additional_storage_hop {
        Predicate::False
    } else if !evidence_complete {
        Predicate::Indeterminate
    } else {
        match operation {
            Operation::ClientExecution => Predicate::False,
            Operation::GatewayExecution
                if data_execution_same_physical_node
                    && !additional_storage_hop =>
            {
                Predicate::True
            }
            Operation::GatewayExecution => Predicate::False,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct NodeIdentity {
    label: String,
    fingerprint: [u8; 32],
}

impl NodeIdentity {
    fn local(label: String) -> AppResult<Self> {
        validate_text(&label, "node label")?;
        let machine = fs::read("/etc/machine-id")
            .map_err(|error| format!("cannot read /etc/machine-id: {error}"))?;
        let boot = fs::read("/proc/sys/kernel/random/boot_id")
            .map_err(|error| format!("cannot read boot_id: {error}"))?;
        let mut hash = Sha256::new();
        hash.update(b"connectable-connected-node-v1\0");
        hash.update(machine);
        hash.update(b"\0");
        hash.update(boot);
        Ok(Self {
            label,
            fingerprint: hash.finalize().into(),
        })
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct DatasetIdentity {
    bytes: u64,
    sha256: [u8; 32],
}

fn identify_file(
    path: &Path,
    chunk_bytes: usize,
) -> AppResult<DatasetIdentity> {
    let file = File::open(path).map_err(|error| {
        format!("cannot open dataset {}: {error}", path.display())
    })?;
    let metadata = file.metadata().map_err(|error| {
        format!("cannot stat dataset {}: {error}", path.display())
    })?;
    if !metadata.is_file() {
        return Err(format!(
            "dataset is not a regular file: {}",
            path.display()
        ));
    }
    let mut reader = BufReader::with_capacity(chunk_bytes, file);
    let mut buffer = vec![0u8; chunk_bytes];
    let mut bytes = 0u64;
    let mut hash = Sha256::new();
    loop {
        let count = reader.read(&mut buffer).map_err(|error| {
            format!("cannot read dataset {}: {error}", path.display())
        })?;
        if count == 0 {
            break;
        }
        bytes = bytes
            .checked_add(wide(count))
            .ok_or_else(|| "dataset byte count overflow".to_owned())?;
        hash.update(&buffer[..count]);
    }
    if bytes != metadata.len() {
        return Err(format!(
            "dataset changed while hashing: metadata={} observed={bytes}",
            metadata.len()
        ));
    }
    Ok(DatasetIdentity {
        bytes,
        sha256: hash.finalize().into(),
    })
}

fn identify_result_file(
    path: &Path,
    chunk_bytes: usize,
) -> AppResult<DatasetIdentity> {
    let file = File::open(path).map_err(|error| {
        format!("cannot open oracle input {}: {error}", path.display())
    })?;
    let metadata = file.metadata().map_err(|error| {
        format!("cannot stat oracle input {}: {error}", path.display())
    })?;
    if !metadata.is_file() {
        return Err(format!(
            "oracle input is not a regular file: {}",
            path.display()
        ));
    }
    let mut reader = BufReader::with_capacity(chunk_bytes, file);
    let mut line = Vec::new();
    let mut result_bytes = 0u64;
    let mut result_hash = Sha256::new();
    let mut input_bytes = 0u64;
    loop {
        line.clear();
        let count = reader.read_until(b'\n', &mut line).map_err(|error| {
            format!("cannot read oracle input {}: {error}", path.display())
        })?;
        if count == 0 {
            break;
        }
        if line.len() > MAX_LINE_BYTES {
            return Err(format!("oracle line exceeds {MAX_LINE_BYTES} bytes"));
        }
        input_bytes = input_bytes
            .checked_add(wide(count))
            .ok_or_else(|| "oracle input byte count overflow".to_owned())?;
        let matches = line.windows(5).any(|window| window == b"ERROR");
        if matches {
            result_bytes =
                result_bytes.checked_add(wide(count)).ok_or_else(|| {
                    "oracle result byte count overflow".to_owned()
                })?;
            result_hash.update(line.as_slice());
        }
    }
    let final_metadata = reader
        .get_ref()
        .metadata()
        .map_err(|error| format!("cannot final-stat oracle input: {error}"))?;
    if input_bytes != metadata.len() || final_metadata.len() != metadata.len() {
        return Err("oracle input changed during scan".to_owned());
    }
    Ok(DatasetIdentity {
        bytes: result_bytes,
        sha256: result_hash.finalize().into(),
    })
}

struct MeteredTcp {
    stream: TcpStream,
    read_wire: u64,
    write_wire: u64,
}

impl MeteredTcp {
    fn new(stream: TcpStream, timeouts: Timeouts) -> AppResult<Self> {
        let socket = Duration::from_secs(timeouts.socket_seconds);
        stream
            .set_nodelay(true)
            .map_err(|error| format!("cannot set TCP_NODELAY: {error}"))?;
        stream
            .set_read_timeout(Some(socket))
            .map_err(|error| format!("cannot set read timeout: {error}"))?;
        stream
            .set_write_timeout(Some(socket))
            .map_err(|error| format!("cannot set write timeout: {error}"))?;
        Ok(Self {
            stream,
            read_wire: 0,
            write_wire: 0,
        })
    }

    fn read_exact(&mut self, bytes: &mut [u8]) -> AppResult<()> {
        self.stream
            .read_exact(bytes)
            .map_err(|error| format!("TCP read failed: {error}"))?;
        self.read_wire = self
            .read_wire
            .checked_add(wide(bytes.len()))
            .ok_or_else(|| "read wire counter overflow".to_owned())?;
        Ok(())
    }

    fn write_all(&mut self, bytes: &[u8]) -> AppResult<()> {
        self.stream
            .write_all(bytes)
            .map_err(|error| format!("TCP write failed: {error}"))?;
        self.write_wire = self
            .write_wire
            .checked_add(wide(bytes.len()))
            .ok_or_else(|| "write wire counter overflow".to_owned())?;
        Ok(())
    }

    fn flush(&mut self) -> AppResult<()> {
        self.stream
            .flush()
            .map_err(|error| format!("TCP flush failed: {error}"))
    }

    fn local_addr(&self) -> AppResult<String> {
        self.stream
            .local_addr()
            .map(|address| address.to_string())
            .map_err(|error| {
                format!("cannot inspect local TCP address: {error}")
            })
    }

    fn peer_addr(&self) -> AppResult<String> {
        self.stream
            .peer_addr()
            .map(|address| address.to_string())
            .map_err(|error| {
                format!("cannot inspect peer TCP address: {error}")
            })
    }
}

fn connect_metered(
    address: SocketAddr,
    role: &str,
    timeouts: Timeouts,
) -> AppResult<MeteredTcp> {
    let stream = TcpStream::connect_timeout(
        &address,
        Duration::from_secs(timeouts.connect_seconds),
    )
    .map_err(|error| format!("cannot connect to {role} {address}: {error}"))?;
    MeteredTcp::new(stream, timeouts)
}

fn accept_with_deadline(
    listener: &TcpListener,
    role: &str,
    timeouts: Timeouts,
) -> AppResult<TcpStream> {
    listener.set_nonblocking(true).map_err(|error| {
        format!("cannot make {role} listener nonblocking: {error}")
    })?;
    let seconds = timeouts.accept_seconds;
    let deadline = Instant::now() + Duration::from_secs(seconds);
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).map_err(|error| {
                    format!(
                        "cannot make accepted {role} socket blocking: {error}"
                    )
                })?;
                return Ok(stream);
            }
            Err(error) if error.kind() == ::std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(format!(
                        "{role} accept deadline exceeded after {seconds}s"
                    ));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(format!("{role} accept failed: {error}")),
        }
    }
}

fn parse_exact_endpoint(value: &str, label: &str) -> AppResult<SocketAddr> {
    let address = value.parse::<SocketAddr>().map_err(|error| {
        format!("invalid {label} endpoint {value:?}: {error}")
    })?;
    if address.ip().is_unspecified() || address.ip().is_multicast() {
        return Err(format!("{label} requires an exact unicast IP endpoint"));
    }
    Ok(address)
}

/// Reads exactly `N` bytes.
fn read_array<const N: usize>(stream: &mut MeteredTcp) -> AppResult<[u8; N]> {
    let mut value = [0u8; N];
    stream.read_exact(&mut value)?;
    Ok(value)
}

/// Reads one protocol tag and stops unless it is `expected`.
fn read_magic(stream: &mut MeteredTcp, expected: &[u8; 8]) -> AppResult<()> {
    let observed = read_array::<8>(stream)?;
    if &observed != expected {
        return Err(format!("protocol magic mismatch: {observed:?}"));
    }
    Ok(())
}

/// Writes one byte.
fn write_u8(stream: &mut MeteredTcp, value: u8) -> AppResult<()> {
    stream.write_all(&[value])
}

/// Reads one byte.
fn read_u8(stream: &mut MeteredTcp) -> AppResult<u8> {
    let [value] = read_array(stream)?;
    Ok(value)
}

/// Writes one little-endian 32-bit integer.
fn write_u32(stream: &mut MeteredTcp, value: u32) -> AppResult<()> {
    stream.write_all(&value.to_le_bytes())
}

/// Reads one little-endian 32-bit integer.
fn read_u32(stream: &mut MeteredTcp) -> AppResult<u32> {
    read_array(stream).map(u32::from_le_bytes)
}

/// Writes one little-endian 64-bit integer.
fn write_u64(stream: &mut MeteredTcp, value: u64) -> AppResult<()> {
    stream.write_all(&value.to_le_bytes())
}

/// Reads one little-endian 64-bit integer.
fn read_u64(stream: &mut MeteredTcp) -> AppResult<u64> {
    read_array(stream).map(u64::from_le_bytes)
}

fn write_optional_hash(
    stream: &mut MeteredTcp,
    value: Option<[u8; 32]>,
) -> AppResult<()> {
    match value {
        Some(hash) => {
            write_u8(stream, 1)?;
            stream.write_all(&hash)
        }
        None => {
            write_u8(stream, 0)?;
            stream.write_all(&[0u8; 32])
        }
    }
}

fn read_optional_hash(stream: &mut MeteredTcp) -> AppResult<Option<[u8; 32]>> {
    let present = read_u8(stream)?;
    let hash = read_array(stream)?;
    match present {
        0 if hash == [0u8; 32] => Ok(None),
        1 if hash != [0u8; 32] => Ok(Some(hash)),
        _ => Err("invalid optional SHA-256 encoding".to_owned()),
    }
}

fn write_string(stream: &mut MeteredTcp, value: &str) -> AppResult<()> {
    validate_text(value, "protocol string")?;
    let len = u32::try_from(value.len())
        .map_err(|_| "protocol string too long".to_owned())?;
    write_u32(stream, len)?;
    stream.write_all(value.as_bytes())
}

fn read_string(stream: &mut MeteredTcp) -> AppResult<String> {
    let len = narrow(read_u32(stream)?);
    if len > MAX_STRING_BYTES {
        return Err(format!(
            "protocol string exceeds {MAX_STRING_BYTES} bytes"
        ));
    }
    let mut value = vec![0u8; len];
    stream.read_exact(&mut value)?;
    String::from_utf8(value)
        .map_err(|error| format!("protocol string is not UTF-8: {error}"))
}

fn validate_text(value: &str, label: &str) -> AppResult<()> {
    if value.is_empty()
        || value.len() > MAX_STRING_BYTES
        || value.contains('\0')
    {
        return Err(format!("invalid {label}"));
    }
    Ok(())
}

fn write_node(stream: &mut MeteredTcp, node: &NodeIdentity) -> AppResult<()> {
    write_string(stream, &node.label)?;
    stream.write_all(&node.fingerprint)
}

fn read_node(stream: &mut MeteredTcp) -> AppResult<NodeIdentity> {
    Ok(NodeIdentity {
        label: read_string(stream)?,
        fingerprint: read_array(stream)?,
    })
}

fn write_dataset(
    stream: &mut MeteredTcp,
    dataset: DatasetIdentity,
) -> AppResult<()> {
    write_u64(stream, dataset.bytes)?;
    stream.write_all(&dataset.sha256)
}

fn read_dataset(stream: &mut MeteredTcp) -> AppResult<DatasetIdentity> {
    Ok(DatasetIdentity {
        bytes: read_u64(stream)?,
        sha256: read_array(stream)?,
    })
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct StreamCounters {
    payload_bytes: u64,
    wire_bytes: u64,
    frames: u64,
}

#[derive(Clone, Debug)]
struct LinkEndpoints {
    applicable: bool,
    configured_listener: String,
    dialed_endpoint: String,
    sender_local: String,
    sender_peer: String,
    receiver_local: String,
    receiver_peer: String,
    endpoint_equal: bool,
}

impl LinkEndpoints {
    fn not_applicable() -> Self {
        Self {
            applicable: false,
            configured_listener: "not-applicable".to_owned(),
            dialed_endpoint: "not-applicable".to_owned(),
            sender_local: "not-applicable".to_owned(),
            sender_peer: "not-applicable".to_owned(),
            receiver_local: "not-applicable".to_owned(),
            receiver_peer: "not-applicable".to_owned(),
            endpoint_equal: false,
        }
    }

    fn measured(
        configured_listener: String,
        dialed_endpoint: String,
        sender_local: String,
        sender_peer: String,
        receiver_local: String,
        receiver_peer: String,
    ) -> Self {
        let endpoint_equal = sender_local == receiver_peer
            && sender_peer == receiver_local
            && configured_listener == sender_local
            && dialed_endpoint == receiver_peer;
        Self {
            applicable: true,
            configured_listener,
            dialed_endpoint,
            sender_local,
            sender_peer,
            receiver_local,
            receiver_peer,
            endpoint_equal,
        }
    }

    fn unavailable(dialed_endpoint: String) -> Self {
        Self {
            applicable: true,
            configured_listener: "unavailable".to_owned(),
            dialed_endpoint,
            sender_local: "unavailable".to_owned(),
            sender_peer: "unavailable".to_owned(),
            receiver_local: "unavailable".to_owned(),
            receiver_peer: "unavailable".to_owned(),
            endpoint_equal: false,
        }
    }
}

fn write_link_endpoints(
    stream: &mut MeteredTcp,
    endpoints: &LinkEndpoints,
) -> AppResult<()> {
    write_u8(stream, u8::from(endpoints.applicable))?;
    write_string(stream, &endpoints.configured_listener)?;
    write_string(stream, &endpoints.dialed_endpoint)?;
    write_string(stream, &endpoints.sender_local)?;
    write_string(stream, &endpoints.sender_peer)?;
    write_string(stream, &endpoints.receiver_local)?;
    write_string(stream, &endpoints.receiver_peer)?;
    write_u8(stream, u8::from(endpoints.endpoint_equal))
}

fn read_link_endpoints(stream: &mut MeteredTcp) -> AppResult<LinkEndpoints> {
    let applicable = match read_u8(stream)? {
        0 => false,
        1 => true,
        other => {
            return Err(format!("invalid endpoint-applicable flag {other}"));
        }
    };
    let endpoints = LinkEndpoints {
        applicable,
        configured_listener: read_string(stream)?,
        dialed_endpoint: read_string(stream)?,
        sender_local: read_string(stream)?,
        sender_peer: read_string(stream)?,
        receiver_local: read_string(stream)?,
        receiver_peer: read_string(stream)?,
        endpoint_equal: match read_u8(stream)? {
            0 => false,
            1 => true,
            other => {
                return Err(format!("invalid endpoint-equal flag {other}"));
            }
        },
    };
    if applicable {
        let recomputed = LinkEndpoints::measured(
            endpoints.configured_listener.clone(),
            endpoints.dialed_endpoint.clone(),
            endpoints.sender_local.clone(),
            endpoints.sender_peer.clone(),
            endpoints.receiver_local.clone(),
            endpoints.receiver_peer.clone(),
        );
        if recomputed.endpoint_equal != endpoints.endpoint_equal {
            return Err(
                "endpoint equality evidence is internally inconsistent"
                    .to_owned(),
            );
        }
    }
    Ok(endpoints)
}

impl StreamCounters {
    fn validate(self) -> AppResult<()> {
        if self == Self::default() {
            return Ok(());
        }
        let expected = self
            .frames
            .checked_mul(4)
            .and_then(|value| value.checked_add(self.payload_bytes))
            .and_then(|value| value.checked_add(4))
            .ok_or_else(|| "wire conservation overflow".to_owned())?;
        if self.wire_bytes != expected {
            return Err(format!(
                "wire conservation failed: expected={expected} observed={}",
                self.wire_bytes
            ));
        }
        Ok(())
    }
}

struct FrameWriter<'a> {
    stream: &'a mut MeteredTcp,
    buffer: Vec<u8>,
    chunk_bytes: usize,
    payload_bytes: u64,
    frames: u64,
    start_wire: u64,
    hash: Sha256,
}

impl<'a> FrameWriter<'a> {
    fn new(stream: &'a mut MeteredTcp, chunk_bytes: usize) -> Self {
        let start_wire = stream.write_wire;
        Self {
            stream,
            buffer: Vec::with_capacity(chunk_bytes),
            chunk_bytes,
            payload_bytes: 0,
            frames: 0,
            start_wire,
            hash: Sha256::new(),
        }
    }

    fn push(&mut self, mut bytes: &[u8]) -> AppResult<()> {
        self.hash.update(bytes);
        self.payload_bytes = self
            .payload_bytes
            .checked_add(wide(bytes.len()))
            .ok_or_else(|| "payload counter overflow".to_owned())?;
        while !bytes.is_empty() {
            let space = self.chunk_bytes - self.buffer.len();
            let take = space.min(bytes.len());
            self.buffer.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
            if self.buffer.len() == self.chunk_bytes {
                self.flush_frame()?;
            }
        }
        Ok(())
    }

    fn flush_frame(&mut self) -> AppResult<()> {
        if self.buffer.is_empty() {
            return Ok(());
        }
        let len = u32::try_from(self.buffer.len())
            .map_err(|_| "frame too large".to_owned())?;
        write_u32(self.stream, len)?;
        self.stream.write_all(&self.buffer)?;
        self.frames = self
            .frames
            .checked_add(1)
            .ok_or_else(|| "frame counter overflow".to_owned())?;
        self.buffer.clear();
        Ok(())
    }

    fn finish(mut self) -> AppResult<(StreamCounters, [u8; 32])> {
        self.flush_frame()?;
        write_u32(self.stream, 0)?;
        self.stream.flush()?;
        let counters = StreamCounters {
            payload_bytes: self.payload_bytes,
            wire_bytes: self.stream.write_wire - self.start_wire,
            frames: self.frames,
        };
        counters.validate()?;
        Ok((counters, self.hash.finalize().into()))
    }
}

fn read_frames(
    stream: &mut MeteredTcp,
    max_frame: usize,
    mut consume: impl FnMut(&[u8]) -> AppResult<()>,
) -> AppResult<(StreamCounters, [u8; 32])> {
    let start_wire = stream.read_wire;
    let mut payload_bytes = 0u64;
    let mut frames = 0u64;
    let mut hash = Sha256::new();
    let mut buffer = vec![0u8; max_frame];
    loop {
        let len = narrow(read_u32(stream)?);
        if len == 0 {
            break;
        }
        if len > max_frame {
            return Err(format!(
                "frame {len} exceeds configured maximum {max_frame}"
            ));
        }
        stream.read_exact(&mut buffer[..len])?;
        let bytes = &buffer[..len];
        payload_bytes = payload_bytes
            .checked_add(wide(len))
            .ok_or_else(|| "payload counter overflow".to_owned())?;
        frames = frames
            .checked_add(1)
            .ok_or_else(|| "frame counter overflow".to_owned())?;
        hash.update(bytes);
        consume(bytes)?;
    }
    let counters = StreamCounters {
        payload_bytes,
        wire_bytes: stream.read_wire - start_wire,
        frames,
    };
    counters.validate()?;
    Ok((counters, hash.finalize().into()))
}

struct LineFilter {
    pending: Vec<u8>,
}

impl LineFilter {
    fn new() -> Self {
        Self {
            pending: Vec::new(),
        }
    }

    fn push(
        &mut self,
        bytes: &[u8],
        mut emit: impl FnMut(&[u8]) -> AppResult<()>,
    ) -> AppResult<()> {
        self.pending.extend_from_slice(bytes);
        if self.pending.len() > MAX_LINE_BYTES && !self.pending.contains(&b'\n')
        {
            return Err(format!("line exceeds {MAX_LINE_BYTES} bytes"));
        }
        let mut consumed = 0usize;
        for (index, byte) in self.pending.iter().enumerate() {
            if *byte == b'\n' {
                let line = &self.pending[consumed..=index];
                if line.len() > MAX_LINE_BYTES {
                    return Err(format!(
                        "completed line exceeds {MAX_LINE_BYTES} bytes"
                    ));
                }
                if contains_literal(line, b"ERROR") {
                    emit(line)?;
                }
                consumed = index + 1;
            }
        }
        if consumed > 0 {
            self.pending.drain(..consumed);
        }
        if self.pending.len() > MAX_LINE_BYTES {
            return Err(format!("line exceeds {MAX_LINE_BYTES} bytes"));
        }
        Ok(())
    }

    fn finish(
        mut self,
        mut emit: impl FnMut(&[u8]) -> AppResult<()>,
    ) -> AppResult<()> {
        if !self.pending.is_empty() && contains_literal(&self.pending, b"ERROR")
        {
            emit(&self.pending)?;
        }
        self.pending.clear();
        Ok(())
    }
}

fn contains_literal(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[derive(Clone, Debug)]
struct HolderHeader {
    node: NodeIdentity,
    dataset: DatasetIdentity,
    link: LinkEndpoints,
}

struct RemoteSource {
    stream: MeteredTcp,
    header: HolderHeader,
    chunk_bytes: usize,
}

impl RemoteSource {
    fn connect(
        endpoint: &str,
        gateway: &NodeIdentity,
        chunk_bytes: usize,
        expected: DatasetIdentity,
        session: &str,
        physical_manifest_sha256: Option<[u8; 32]>,
        timeouts: Timeouts,
    ) -> AppResult<Self> {
        let socket = endpoint.parse::<SocketAddr>().map_err(|error| {
            format!("invalid holder endpoint {endpoint:?}: {error}")
        })?;
        let mut stream = connect_metered(socket, "holder", timeouts)?;
        let receiver_local = stream.local_addr()?;
        let receiver_peer = stream.peer_addr()?;
        stream.write_all(HOLDER_MAGIC)?;
        write_u32(&mut stream, PROTOCOL_VERSION)?;
        write_string(&mut stream, session)?;
        write_optional_hash(&mut stream, physical_manifest_sha256)?;
        write_node(&mut stream, gateway)?;
        write_u32(&mut stream, frame_bytes(chunk_bytes)?)?;
        write_dataset(&mut stream, expected)?;
        stream.flush()?;
        read_magic(&mut stream, RESPONSE_MAGIC)?;
        if read_u32(&mut stream)? != PROTOCOL_VERSION {
            return Err("holder protocol version mismatch".to_owned());
        }
        if read_string(&mut stream)? != session
            || read_optional_hash(&mut stream)? != physical_manifest_sha256
        {
            return Err(
                "holder session or physical manifest mismatch".to_owned()
            );
        }
        let node = read_node(&mut stream)?;
        let dataset = read_dataset(&mut stream)?;
        if dataset != expected {
            return Err(
                "holder manifest differs from requested manifest".to_owned()
            );
        }
        let configured_listener = read_string(&mut stream)?;
        let sender_local = read_string(&mut stream)?;
        let sender_peer = read_string(&mut stream)?;
        let link = LinkEndpoints::measured(
            configured_listener,
            endpoint.to_owned(),
            sender_local,
            sender_peer,
            receiver_local,
            receiver_peer,
        );
        Ok(Self {
            stream,
            header: HolderHeader {
                node,
                dataset,
                link,
            },
            chunk_bytes,
        })
    }

    fn stream(
        mut self,
        consume: impl FnMut(&[u8]) -> AppResult<()>,
    ) -> AppResult<InputResult> {
        let (gateway_receiver, observed_hash) =
            read_frames(&mut self.stream, self.chunk_bytes, consume)?;
        read_magic(&mut self.stream, TERMINAL_MAGIC)?;
        let holder_sender = read_counters(&mut self.stream)?;
        let terminal_hash = read_array(&mut self.stream)?;
        let status = read_u8(&mut self.stream)?;
        let message = read_string(&mut self.stream)?;
        if status != 1 || message != "success" {
            return Err(format!("holder failed: {message}"));
        }
        if gateway_receiver != holder_sender
            || observed_hash != terminal_hash
            || holder_sender.payload_bytes != self.header.dataset.bytes
            || terminal_hash != self.header.dataset.sha256
        {
            return Err(
                "holder terminal or dataset identity mismatch".to_owned()
            );
        }
        Ok(InputResult {
            dataset: self.header.dataset,
            holder_gateway_sender: holder_sender,
            holder_gateway_receiver: gateway_receiver,
            observed_hash,
        })
    }
}

#[derive(Clone, Debug)]
struct InputResult {
    dataset: DatasetIdentity,
    holder_gateway_sender: StreamCounters,
    holder_gateway_receiver: StreamCounters,
    observed_hash: [u8; 32],
}

fn stream_local_input(
    path: &Path,
    expected: DatasetIdentity,
    chunk_bytes: usize,
    mut consume: impl FnMut(&[u8]) -> AppResult<()>,
) -> AppResult<InputResult> {
    let file = File::open(path).map_err(|error| {
        format!("cannot open co-located dataset {}: {error}", path.display())
    })?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("cannot stat co-located dataset: {error}"))?;
    if !metadata.is_file() {
        return Err("co-located dataset is not a regular file".to_owned());
    }
    if metadata.len() != expected.bytes {
        return Err(format!(
            "co-located dataset length differs from manifest: expected={} observed={}",
            expected.bytes,
            metadata.len()
        ));
    }
    let mut reader = BufReader::with_capacity(chunk_bytes, file);
    let mut buffer = vec![0u8; chunk_bytes];
    let mut bytes = 0u64;
    let mut hash = Sha256::new();
    loop {
        let count = reader.read(&mut buffer).map_err(|error| {
            format!("cannot read co-located dataset: {error}")
        })?;
        if count == 0 {
            break;
        }
        bytes = bytes
            .checked_add(wide(count))
            .ok_or_else(|| "input byte count overflow".to_owned())?;
        hash.update(&buffer[..count]);
        consume(&buffer[..count])?;
    }
    let observed_hash: [u8; 32] = hash.finalize().into();
    let final_metadata = reader.get_ref().metadata().map_err(|error| {
        format!("cannot final-stat co-located dataset: {error}")
    })?;
    if bytes != expected.bytes
        || observed_hash != expected.sha256
        || final_metadata.len() != expected.bytes
    {
        return Err(
            "co-located dataset differs from manifest during trial".to_owned()
        );
    }
    Ok(InputResult {
        dataset: expected,
        holder_gateway_sender: StreamCounters::default(),
        holder_gateway_receiver: StreamCounters::default(),
        observed_hash,
    })
}

#[derive(Clone, Debug)]
struct GatewayConfig {
    placement: Placement,
    operation: Operation,
    node: NodeIdentity,
    dataset: Option<PathBuf>,
    holder: Option<String>,
    expected: DatasetIdentity,
    session: String,
    physical_manifest_sha256: Option<[u8; 32]>,
    configured_listen: String,
    chunk_bytes: usize,
    timeouts: Timeouts,
}

#[derive(Clone, Debug)]
struct GatewayTerminal {
    input: DatasetIdentity,
    result_bytes: u64,
    result_sha256: Option<[u8; 32]>,
    holder_gateway_sender: StreamCounters,
    holder_gateway_receiver: StreamCounters,
    gateway_client_sender: StreamCounters,
}

#[derive(Clone, Debug)]
struct HolderConfig {
    configured_listen: String,
    dataset_path: PathBuf,
    node: NodeIdentity,
    expected: DatasetIdentity,
    session: String,
    physical_manifest_sha256: Option<[u8; 32]>,
    chunk_bytes: usize,
    timeouts: Timeouts,
}

fn serve_holder_once(
    listener: TcpListener,
    config: HolderConfig,
) -> AppResult<()> {
    let socket = accept_with_deadline(&listener, "holder", config.timeouts)?;
    let mut stream = MeteredTcp::new(socket, config.timeouts)?;
    let sender_local = stream.local_addr()?;
    let sender_peer = stream.peer_addr()?;
    read_magic(&mut stream, HOLDER_MAGIC)?;
    if read_u32(&mut stream)? != PROTOCOL_VERSION {
        return Err("gateway/holder protocol version mismatch".to_owned());
    }
    if read_string(&mut stream)? != config.session
        || read_optional_hash(&mut stream)? != config.physical_manifest_sha256
    {
        return Err(
            "gateway/holder session or physical manifest mismatch".to_owned()
        );
    }
    let _gateway = read_node(&mut stream)?;
    let requested_chunk = narrow(read_u32(&mut stream)?);
    let requested_dataset = read_dataset(&mut stream)?;
    if requested_chunk == 0
        || requested_chunk > MAX_CHUNK_BYTES
        || requested_chunk != config.chunk_bytes
    {
        return Err("gateway requested an invalid chunk size".to_owned());
    }
    if requested_dataset != config.expected {
        return Err("gateway requested a different dataset manifest".to_owned());
    }
    let file = File::open(&config.dataset_path)
        .map_err(|error| format!("holder cannot open dataset: {error}"))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("holder cannot stat dataset: {error}"))?;
    if !metadata.is_file() || metadata.len() != config.expected.bytes {
        return Err(format!(
            "holder dataset metadata differs from manifest: expected-bytes={} observed-bytes={}",
            config.expected.bytes,
            metadata.len()
        ));
    }
    stream.write_all(RESPONSE_MAGIC)?;
    write_u32(&mut stream, PROTOCOL_VERSION)?;
    write_string(&mut stream, &config.session)?;
    write_optional_hash(&mut stream, config.physical_manifest_sha256)?;
    write_node(&mut stream, &config.node)?;
    write_dataset(&mut stream, config.expected)?;
    write_string(&mut stream, &config.configured_listen)?;
    write_string(&mut stream, &sender_local)?;
    write_string(&mut stream, &sender_peer)?;
    let mut writer = FrameWriter::new(&mut stream, config.chunk_bytes);
    let mut reader = BufReader::with_capacity(config.chunk_bytes, file);
    let mut buffer = vec![0u8; config.chunk_bytes];
    loop {
        let count = reader
            .read(&mut buffer)
            .map_err(|error| format!("holder dataset read failed: {error}"))?;
        if count == 0 {
            break;
        }
        writer.push(&buffer[..count])?;
    }
    let (counters, observed_hash) = writer.finish()?;
    let final_metadata = reader.get_ref().metadata().map_err(|error| {
        format!("holder cannot final-stat dataset: {error}")
    })?;
    if counters.payload_bytes != config.expected.bytes
        || observed_hash != config.expected.sha256
        || final_metadata.len() != config.expected.bytes
    {
        return Err(
            "holder dataset differs from manifest during transfer".to_owned()
        );
    }
    stream.write_all(TERMINAL_MAGIC)?;
    write_counters(&mut stream, counters)?;
    stream.write_all(&observed_hash)?;
    write_u8(&mut stream, 1)?;
    write_string(&mut stream, "success")?;
    stream.flush()
}

fn serve_gateway_once(
    listener: TcpListener,
    config: GatewayConfig,
) -> AppResult<()> {
    let gateway_endpoint = listener
        .local_addr()
        .map_err(|error| format!("cannot inspect gateway endpoint: {error}"))?
        .to_string();
    let socket = accept_with_deadline(&listener, "gateway", config.timeouts)?;
    let mut client = MeteredTcp::new(socket, config.timeouts)?;
    let gateway_client_local = client.local_addr()?;
    let gateway_client_peer = client.peer_addr()?;
    read_magic(&mut client, CLIENT_MAGIC)?;
    if read_u32(&mut client)? != PROTOCOL_VERSION {
        return Err("client/gateway protocol version mismatch".to_owned());
    }
    if read_string(&mut client)? != config.session
        || read_optional_hash(&mut client)? != config.physical_manifest_sha256
    {
        return Err(
            "client/gateway session or physical manifest mismatch".to_owned()
        );
    }
    let requested_placement = Placement::from_code(read_u8(&mut client)?)?;
    let requested_operation = Operation::from_code(read_u8(&mut client)?)?;
    let _client_node = read_node(&mut client)?;
    let requested_chunk = narrow(read_u32(&mut client)?);
    let requested_dataset = read_dataset(&mut client)?;
    if requested_placement != config.placement
        || requested_operation != config.operation
        || requested_chunk != config.chunk_bytes
        || requested_dataset != config.expected
    {
        return Err(
            "client request does not match gateway condition".to_owned()
        );
    }

    let mut remote = match config.placement {
        Placement::Remote => Some(RemoteSource::connect(
            config.holder.as_deref().ok_or_else(|| {
                "remote gateway lacks holder endpoint".to_owned()
            })?,
            &config.node,
            config.chunk_bytes,
            config.expected,
            &config.session,
            config.physical_manifest_sha256,
            config.timeouts,
        )?),
        Placement::CoLocated => None,
    };
    let (dataset_header, data_node, data_endpoint, holder_gateway_endpoints) =
        match remote.as_ref() {
            Some(source) => (
                source.header.dataset,
                source.header.node.clone(),
                source.header.link.configured_listener.clone(),
                source.header.link.clone(),
            ),
            None => {
                let path = config.dataset.as_deref().ok_or_else(|| {
                    "co-located gateway lacks dataset path".to_owned()
                })?;
                (
                    config.expected,
                    config.node.clone(),
                    format!("local-file:{}", path.display()),
                    LinkEndpoints::not_applicable(),
                )
            }
        };

    client.write_all(RESPONSE_MAGIC)?;
    write_u32(&mut client, PROTOCOL_VERSION)?;
    write_string(&mut client, &config.session)?;
    write_optional_hash(&mut client, config.physical_manifest_sha256)?;
    write_u8(&mut client, config.placement.code())?;
    write_u8(&mut client, config.operation.code())?;
    write_node(&mut client, &config.node)?;
    write_node(&mut client, &data_node)?;
    write_dataset(&mut client, dataset_header)?;
    write_string(&mut client, &gateway_endpoint)?;
    write_string(&mut client, &data_endpoint)?;
    write_link_endpoints(&mut client, &holder_gateway_endpoints)?;
    write_string(&mut client, &config.configured_listen)?;
    write_string(&mut client, &gateway_client_local)?;
    write_string(&mut client, &gateway_client_peer)?;

    let (input, client_counters, gateway_result_hash) = {
        let mut output = FrameWriter::new(&mut client, config.chunk_bytes);
        match config.operation {
            Operation::ClientExecution => {
                let input = match remote.take() {
                    Some(source) => {
                        source.stream(|chunk| output.push(chunk))?
                    }
                    None => stream_local_input(
                        config.dataset.as_deref().unwrap(),
                        config.expected,
                        config.chunk_bytes,
                        |chunk| output.push(chunk),
                    )?,
                };
                let (client_counters, raw_hash) = output.finish()?;
                if raw_hash != input.dataset.sha256 {
                    return Err(
                        "gateway raw output hash differs from input".to_owned()
                    );
                }
                (input, client_counters, None)
            }
            Operation::GatewayExecution => {
                let mut filter = LineFilter::new();
                let input = match remote.take() {
                    Some(source) => source.stream(|chunk| {
                        filter.push(chunk, |line| output.push(line))
                    })?,
                    None => stream_local_input(
                        config.dataset.as_deref().unwrap(),
                        config.expected,
                        config.chunk_bytes,
                        |chunk| filter.push(chunk, |line| output.push(line)),
                    )?,
                };
                filter.finish(|line| output.push(line))?;
                let (client_counters, result_hash) = output.finish()?;
                (input, client_counters, Some(result_hash))
            }
        }
    };
    if input.dataset != dataset_header
        || input.observed_hash != dataset_header.sha256
    {
        return Err("gateway input differs from announced dataset".to_owned());
    }
    input.holder_gateway_sender.validate()?;
    input.holder_gateway_receiver.validate()?;
    client_counters.validate()?;
    let terminal = GatewayTerminal {
        input: input.dataset,
        result_bytes: client_counters.payload_bytes,
        result_sha256: gateway_result_hash,
        holder_gateway_sender: input.holder_gateway_sender,
        holder_gateway_receiver: input.holder_gateway_receiver,
        gateway_client_sender: client_counters,
    };
    write_gateway_terminal(&mut client, &terminal)?;
    client.flush()?;
    read_magic(&mut client, ACK_MAGIC)?;
    let ack_status = read_u8(&mut client)?;
    let ack_message = read_string(&mut client)?;
    if ack_status != 1 || ack_message != "success" {
        return Err(format!("client rejected trial: {ack_message}"));
    }
    Ok(())
}

fn write_counters(
    stream: &mut MeteredTcp,
    counters: StreamCounters,
) -> AppResult<()> {
    write_u64(stream, counters.payload_bytes)?;
    write_u64(stream, counters.wire_bytes)?;
    write_u64(stream, counters.frames)
}

fn read_counters(stream: &mut MeteredTcp) -> AppResult<StreamCounters> {
    let counters = StreamCounters {
        payload_bytes: read_u64(stream)?,
        wire_bytes: read_u64(stream)?,
        frames: read_u64(stream)?,
    };
    counters.validate()?;
    Ok(counters)
}

fn write_gateway_terminal(
    stream: &mut MeteredTcp,
    terminal: &GatewayTerminal,
) -> AppResult<()> {
    stream.write_all(TERMINAL_MAGIC)?;
    write_dataset(stream, terminal.input)?;
    write_u64(stream, terminal.result_bytes)?;
    match terminal.result_sha256 {
        Some(hash) => {
            write_u8(stream, 1)?;
            stream.write_all(&hash)?;
        }
        None => {
            write_u8(stream, 0)?;
            stream.write_all(&[0u8; 32])?;
        }
    }
    write_counters(stream, terminal.holder_gateway_sender)?;
    write_counters(stream, terminal.holder_gateway_receiver)?;
    write_counters(stream, terminal.gateway_client_sender)?;
    write_u8(stream, 1)?;
    write_string(stream, "success")
}

fn read_gateway_terminal(
    stream: &mut MeteredTcp,
) -> AppResult<GatewayTerminal> {
    read_magic(stream, TERMINAL_MAGIC)?;
    let input = read_dataset(stream)?;
    let result_bytes = read_u64(stream)?;
    let has_result_hash = read_u8(stream)?;
    let result_hash = read_array(stream)?;
    let holder_gateway_sender = read_counters(stream)?;
    let holder_gateway_receiver = read_counters(stream)?;
    let gateway_client_sender = read_counters(stream)?;
    let status = read_u8(stream)?;
    let message = read_string(stream)?;
    if status != 1 || message != "success" {
        return Err(format!("gateway failed: {message}"));
    }
    Ok(GatewayTerminal {
        input,
        result_bytes,
        result_sha256: match has_result_hash {
            0 => None,
            1 => Some(result_hash),
            other => return Err(format!("invalid result-hash flag {other}")),
        },
        holder_gateway_sender,
        holder_gateway_receiver,
        gateway_client_sender,
    })
}

#[derive(Clone, Debug)]
struct PlacementRecord {
    record_id: String,
    condition: String,
    placement: Placement,
    operation: Operation,
    dataset: DatasetIdentity,
    data_node: NodeIdentity,
    gateway_node: NodeIdentity,
    client_node: NodeIdentity,
    data_gateway_same_physical_node: bool,
    data_execution_same_physical_node: bool,
    additional_storage_hop: bool,
    in_storage_node_predicate: Predicate,
    fingerprint_consistent: bool,
    physical_manifest_sha256: Option<[u8; 32]>,
    holder_gateway_endpoints: LinkEndpoints,
    gateway_client_endpoints: LinkEndpoints,
    gateway_endpoint: String,
    data_endpoint: String,
    validated: bool,
}

#[derive(Clone, Debug)]
struct TrialRecord {
    session: String,
    block: usize,
    trial: usize,
    randomized_position: usize,
    condition: String,
    placement_record_id: String,
    placement: Placement,
    operation: Operation,
    start_unix_ns: u128,
    elapsed_ns: u128,
    dataset: DatasetIdentity,
    expected_result: DatasetIdentity,
    result_bytes: u64,
    result_sha256: [u8; 32],
    holder_gateway_sender: StreamCounters,
    holder_gateway_receiver: StreamCounters,
    gateway_client_sender: StreamCounters,
    gateway_client_receiver: StreamCounters,
    holder_gateway_endpoints: LinkEndpoints,
    gateway_client_endpoints: LinkEndpoints,
    additional_storage_hop: bool,
    in_storage_node_predicate: Predicate,
    byte_conservation: bool,
    hash_conservation: bool,
    result_oracle_conservation: bool,
    endpoint_conservation: bool,
    fingerprint_consistent: bool,
    physical_manifest_sha256: Option<[u8; 32]>,
    validated: bool,
    status: String,
}

#[derive(Clone, Debug)]
struct ClientConfig {
    gateway: String,
    placement: Placement,
    operation: Operation,
    node: NodeIdentity,
    expected: DatasetIdentity,
    expected_result: DatasetIdentity,
    chunk_bytes: usize,
    session: String,
    block: usize,
    trial: usize,
    randomized_position: usize,
    diagnostic_only: bool,
    physical_manifest_sha256: Option<[u8; 32]>,
    timeouts: Timeouts,
}

struct ClientOutcome {
    trial: TrialRecord,
    placement: PlacementRecord,
    accepted: bool,
}

fn run_client(config: ClientConfig) -> AppResult<ClientOutcome> {
    let gateway_addr = config
        .gateway
        .parse::<SocketAddr>()
        .map_err(|error| format!("invalid gateway endpoint: {error}"))?;
    let start_wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("system clock precedes epoch: {error}"))?
        .as_nanos();
    let start = Instant::now();
    let mut stream = connect_metered(gateway_addr, "gateway", config.timeouts)?;
    let client_local = stream.local_addr()?;
    let client_peer = stream.peer_addr()?;
    stream.write_all(CLIENT_MAGIC)?;
    write_u32(&mut stream, PROTOCOL_VERSION)?;
    write_string(&mut stream, &config.session)?;
    write_optional_hash(&mut stream, config.physical_manifest_sha256)?;
    write_u8(&mut stream, config.placement.code())?;
    write_u8(&mut stream, config.operation.code())?;
    write_node(&mut stream, &config.node)?;
    write_u32(&mut stream, frame_bytes(config.chunk_bytes)?)?;
    write_dataset(&mut stream, config.expected)?;
    stream.flush()?;

    read_magic(&mut stream, RESPONSE_MAGIC)?;
    if read_u32(&mut stream)? != PROTOCOL_VERSION {
        return Err("gateway response version mismatch".to_owned());
    }
    if read_string(&mut stream)? != config.session
        || read_optional_hash(&mut stream)? != config.physical_manifest_sha256
    {
        return Err(
            "gateway response session or physical manifest mismatch".to_owned()
        );
    }
    let placement = Placement::from_code(read_u8(&mut stream)?)?;
    let operation = Operation::from_code(read_u8(&mut stream)?)?;
    if placement != config.placement || operation != config.operation {
        return Err("gateway response condition mismatch".to_owned());
    }
    let gateway_node = read_node(&mut stream)?;
    let data_node = read_node(&mut stream)?;
    let dataset = read_dataset(&mut stream)?;
    if dataset != config.expected {
        return Err(
            "gateway dataset manifest differs from client manifest".to_owned()
        );
    }
    let gateway_endpoint = read_string(&mut stream)?;
    let data_endpoint = read_string(&mut stream)?;
    let holder_gateway_endpoints = read_link_endpoints(&mut stream)?;
    let gateway_configured_listener = read_string(&mut stream)?;
    let gateway_sender_local = read_string(&mut stream)?;
    let gateway_sender_peer = read_string(&mut stream)?;
    let gateway_client_endpoints = LinkEndpoints::measured(
        gateway_configured_listener,
        config.gateway.clone(),
        gateway_sender_local,
        gateway_sender_peer,
        client_local,
        client_peer,
    );

    let mut result_hash = Sha256::new();
    let mut result_bytes = 0u64;
    let mut raw_hash = Sha256::new();
    let mut filter = LineFilter::new();
    let (observed_client, received_hash) = match operation {
        Operation::ClientExecution => {
            read_frames(&mut stream, config.chunk_bytes, |chunk| {
                raw_hash.update(chunk);
                filter.push(chunk, |line| {
                    result_hash.update(line);
                    result_bytes =
                        result_bytes.checked_add(wide(line.len())).ok_or_else(
                            || "result byte count overflow".to_owned(),
                        )?;
                    Ok(())
                })
            })?
        }
        Operation::GatewayExecution => {
            read_frames(&mut stream, config.chunk_bytes, |chunk| {
                result_hash.update(chunk);
                result_bytes = result_bytes
                    .checked_add(wide(chunk.len()))
                    .ok_or_else(|| "result byte count overflow".to_owned())?;
                Ok(())
            })?
        }
    };
    if operation == Operation::ClientExecution {
        filter.finish(|line| {
            result_hash.update(line);
            result_bytes = result_bytes
                .checked_add(wide(line.len()))
                .ok_or_else(|| "result byte count overflow".to_owned())?;
            Ok(())
        })?;
    }
    let result_sha256: [u8; 32] = result_hash.finalize().into();
    let terminal = read_gateway_terminal(&mut stream)?;
    let mut failures = Vec::new();
    let result_oracle_conservation = result_bytes
        == config.expected_result.bytes
        && result_sha256 == config.expected_result.sha256;
    if !result_oracle_conservation {
        failures.push("result differs from independent oracle manifest");
    }
    if terminal.input != dataset {
        failures.push("terminal dataset identity differs from header");
    }
    let raw_input_conservation = if operation == Operation::ClientExecution {
        observed_client.payload_bytes == dataset.bytes
            && <[u8; 32]>::from(raw_hash.finalize()) == dataset.sha256
    } else {
        true
    };
    if operation == Operation::ClientExecution {
        if !raw_input_conservation {
            failures.push("client did not receive the exact raw dataset");
        }
        if terminal.result_sha256.is_some() {
            failures.push("client-execution terminal unexpectedly supplies a gateway result hash");
        }
    } else {
        if terminal.result_bytes != result_bytes
            || terminal.result_sha256 != Some(result_sha256)
            || received_hash != result_sha256
        {
            failures.push("gateway-execution result identity mismatch");
        }
    }
    let expected_storage_payload = match placement {
        Placement::CoLocated => 0,
        Placement::Remote => dataset.bytes,
    };
    let holder_gateway_counter_conservation =
        terminal.holder_gateway_sender == terminal.holder_gateway_receiver;
    if !holder_gateway_counter_conservation {
        failures.push("V_HG sender and receiver counters disagree");
    }
    if terminal.holder_gateway_sender.payload_bytes != expected_storage_payload
        || terminal.holder_gateway_receiver.payload_bytes
            != expected_storage_payload
    {
        failures.push(
            "V_HG holder-to-gateway payload violates placement condition",
        );
    }
    let expected_client_payload = match operation {
        Operation::ClientExecution => dataset.bytes,
        Operation::GatewayExecution => result_bytes,
    };
    let gateway_client_counter_conservation =
        terminal.gateway_client_sender == observed_client;
    if !gateway_client_counter_conservation {
        failures.push("V_GC sender and receiver counters disagree");
    }
    if terminal.gateway_client_sender.payload_bytes != expected_client_payload
        || observed_client.payload_bytes != expected_client_payload
    {
        failures.push(
            "V_GC gateway-to-client payload violates operation condition",
        );
    }
    let data_gateway_same_physical_node =
        data_node.fingerprint == gateway_node.fingerprint;
    let identities_complete = data_node.fingerprint != [0u8; 32]
        && gateway_node.fingerprint != [0u8; 32]
        && config.node.fingerprint != [0u8; 32];
    if !identities_complete && !config.diagnostic_only {
        failures.push("physical identity evidence is incomplete");
    }
    let placement_unverified = config.diagnostic_only
        && placement == Placement::Remote
        && data_gateway_same_physical_node;
    match placement {
        Placement::CoLocated if !data_gateway_same_physical_node => failures
            .push("co-located placement has different physical fingerprints"),
        Placement::Remote
            if data_gateway_same_physical_node && !config.diagnostic_only =>
        {
            failures
                .push("remote placement has identical physical fingerprints")
        }
        _ => {}
    }
    let execution_node = match operation {
        Operation::ClientExecution => &config.node,
        Operation::GatewayExecution => &gateway_node,
    };
    let data_execution_same_physical_node =
        data_node.fingerprint == execution_node.fingerprint;
    let additional_storage_hop = terminal.holder_gateway_sender.payload_bytes
        > 0
        || terminal.holder_gateway_receiver.payload_bytes > 0;
    let fingerprint_consistent = identities_complete
        && match placement {
            Placement::CoLocated => {
                data_gateway_same_physical_node
                    && config.node.fingerprint != gateway_node.fingerprint
            }
            Placement::Remote => {
                !data_gateway_same_physical_node
                    && config.node.fingerprint != gateway_node.fingerprint
                    && config.node.fingerprint != data_node.fingerprint
            }
        };
    if !config.diagnostic_only && !fingerprint_consistent {
        failures
            .push("role fingerprints do not establish the physical placement");
    }
    let endpoint_conservation = (!holder_gateway_endpoints.applicable
        || holder_gateway_endpoints.endpoint_equal)
        && gateway_client_endpoints.endpoint_equal;
    if !endpoint_conservation {
        failures
            .push("configured, dialed, and actual socket endpoints disagree");
    }
    let byte_conservation = holder_gateway_counter_conservation
        && gateway_client_counter_conservation
        && terminal.holder_gateway_sender.payload_bytes
            == expected_storage_payload
        && terminal.holder_gateway_receiver.payload_bytes
            == expected_storage_payload
        && terminal.gateway_client_sender.payload_bytes
            == expected_client_payload
        && observed_client.payload_bytes == expected_client_payload;
    let hash_conservation = terminal.input == dataset
        && raw_input_conservation
        && match operation {
            Operation::ClientExecution => received_hash == dataset.sha256,
            Operation::GatewayExecution => {
                terminal.result_bytes == result_bytes
                    && terminal.result_sha256 == Some(result_sha256)
                    && received_hash == result_sha256
            }
        };
    let evidence_complete = identities_complete
        && byte_conservation
        && hash_conservation
        && result_oracle_conservation
        && endpoint_conservation;
    let in_storage_node_predicate = evaluate_in_storage_node_predicate(
        config.diagnostic_only,
        placement,
        operation,
        data_execution_same_physical_node,
        additional_storage_hop,
        evidence_complete,
    );
    if config.physical_manifest_sha256.is_none() && !config.diagnostic_only {
        failures.push("physical run lacks a bound external manifest SHA-256");
    }
    if config.physical_manifest_sha256.is_some() && config.diagnostic_only {
        failures.push("diagnostic run must not bind a physical manifest");
    }
    let validated = config.physical_manifest_sha256.is_some()
        && fingerprint_consistent
        && evidence_complete
        && !config.diagnostic_only
        && failures.is_empty();
    let condition = condition_name(operation, placement);
    let placement_record_id = placement_record_id(
        dataset,
        placement,
        operation,
        (
            &data_node.fingerprint,
            &gateway_node.fingerprint,
            &config.node.fingerprint,
        ),
        config.physical_manifest_sha256,
        &config.session,
    );
    let status = if failures.is_empty() {
        if placement_unverified {
            "pass-diagnostic-with-placement-unverified".to_owned()
        } else if config.diagnostic_only {
            "pass-diagnostic".to_owned()
        } else if validated {
            "pass-validated".to_owned()
        } else {
            "pass-evidence-complete".to_owned()
        }
    } else {
        format!("fail:{}", failures.join(";"))
    };
    stream.write_all(ACK_MAGIC)?;
    write_u8(&mut stream, u8::from(failures.is_empty()))?;
    write_string(
        &mut stream,
        if failures.is_empty() {
            "success"
        } else {
            &status
        },
    )?;
    stream.flush()?;
    let elapsed_ns = start.elapsed().as_nanos();
    let placement_record = PlacementRecord {
        record_id: placement_record_id.clone(),
        condition: condition.clone(),
        placement,
        operation,
        dataset,
        data_node,
        gateway_node,
        client_node: config.node,
        data_gateway_same_physical_node,
        data_execution_same_physical_node,
        additional_storage_hop,
        in_storage_node_predicate,
        fingerprint_consistent,
        physical_manifest_sha256: config.physical_manifest_sha256,
        holder_gateway_endpoints: holder_gateway_endpoints.clone(),
        gateway_client_endpoints: gateway_client_endpoints.clone(),
        gateway_endpoint,
        data_endpoint,
        validated,
    };
    let trial = TrialRecord {
        session: config.session,
        block: config.block,
        trial: config.trial,
        randomized_position: config.randomized_position,
        condition,
        placement_record_id,
        placement,
        operation,
        start_unix_ns: start_wall,
        elapsed_ns,
        dataset,
        expected_result: config.expected_result,
        result_bytes,
        result_sha256,
        holder_gateway_sender: terminal.holder_gateway_sender,
        holder_gateway_receiver: terminal.holder_gateway_receiver,
        gateway_client_sender: terminal.gateway_client_sender,
        gateway_client_receiver: observed_client,
        holder_gateway_endpoints,
        gateway_client_endpoints,
        additional_storage_hop,
        in_storage_node_predicate,
        byte_conservation,
        hash_conservation,
        result_oracle_conservation,
        endpoint_conservation,
        fingerprint_consistent,
        physical_manifest_sha256: config.physical_manifest_sha256,
        validated,
        status,
    };
    Ok(ClientOutcome {
        trial,
        placement: placement_record,
        accepted: failures.is_empty(),
    })
}

fn failed_client_outcome(
    config: &ClientConfig,
    start_unix_ns: u128,
    elapsed_ns: u128,
    error: &str,
) -> ClientOutcome {
    let unavailable = NodeIdentity {
        label: "unavailable".to_owned(),
        fingerprint: [0u8; 32],
    };
    let holder_gateway_endpoints = match config.placement {
        Placement::CoLocated => LinkEndpoints::not_applicable(),
        Placement::Remote => {
            LinkEndpoints::unavailable("unavailable".to_owned())
        }
    };
    let gateway_client_endpoints =
        LinkEndpoints::unavailable(config.gateway.clone());
    let condition = condition_name(config.operation, config.placement);
    let record_id = placement_record_id(
        config.expected,
        config.placement,
        config.operation,
        (
            &unavailable.fingerprint,
            &unavailable.fingerprint,
            &config.node.fingerprint,
        ),
        config.physical_manifest_sha256,
        &config.session,
    );
    let status = format!("fail:protocol-or-transport:{error}");
    let placement = PlacementRecord {
        record_id: record_id.clone(),
        condition: condition.clone(),
        placement: config.placement,
        operation: config.operation,
        dataset: config.expected,
        data_node: unavailable.clone(),
        gateway_node: unavailable,
        client_node: config.node.clone(),
        data_gateway_same_physical_node: false,
        data_execution_same_physical_node: false,
        additional_storage_hop: false,
        in_storage_node_predicate: Predicate::Indeterminate,
        fingerprint_consistent: false,
        physical_manifest_sha256: config.physical_manifest_sha256,
        holder_gateway_endpoints: holder_gateway_endpoints.clone(),
        gateway_client_endpoints: gateway_client_endpoints.clone(),
        gateway_endpoint: config.gateway.clone(),
        data_endpoint: "unavailable".to_owned(),
        validated: false,
    };
    let trial = TrialRecord {
        session: config.session.clone(),
        block: config.block,
        trial: config.trial,
        randomized_position: config.randomized_position,
        condition,
        placement_record_id: record_id,
        placement: config.placement,
        operation: config.operation,
        start_unix_ns,
        elapsed_ns,
        dataset: config.expected,
        expected_result: config.expected_result,
        result_bytes: 0,
        result_sha256: [0u8; 32],
        holder_gateway_sender: StreamCounters::default(),
        holder_gateway_receiver: StreamCounters::default(),
        gateway_client_sender: StreamCounters::default(),
        gateway_client_receiver: StreamCounters::default(),
        holder_gateway_endpoints,
        gateway_client_endpoints,
        additional_storage_hop: false,
        in_storage_node_predicate: Predicate::Indeterminate,
        byte_conservation: false,
        hash_conservation: false,
        result_oracle_conservation: false,
        endpoint_conservation: false,
        fingerprint_consistent: false,
        physical_manifest_sha256: config.physical_manifest_sha256,
        validated: false,
        status,
    };
    ClientOutcome {
        trial,
        placement,
        accepted: false,
    }
}

fn placement_record_id(
    dataset: DatasetIdentity,
    placement: Placement,
    operation: Operation,
    node_fingerprints: (&[u8; 32], &[u8; 32], &[u8; 32]),
    physical_manifest_sha256: Option<[u8; 32]>,
    session: &str,
) -> String {
    let (data_node, gateway_node, client_node) = node_fingerprints;
    let mut hash = Sha256::new();
    hash.update(SCHEMA.as_bytes());
    hash.update(dataset.bytes.to_le_bytes());
    hash.update(dataset.sha256);
    hash.update([placement.code()]);
    hash.update([operation.code()]);
    hash.update(data_node);
    hash.update(gateway_node);
    hash.update(match operation {
        Operation::ClientExecution => client_node,
        Operation::GatewayExecution => gateway_node,
    });
    hash.update(client_node);
    hash.update([u8::from(physical_manifest_sha256.is_some())]);
    hash.update(physical_manifest_sha256.unwrap_or([0u8; 32]));
    hash.update(session.as_bytes());
    hex(&hash.finalize())
}

fn command_generate(arguments: GenerateArguments) -> AppResult<()> {
    let GenerateArguments {
        output,
        records,
        error_every,
        payload_bytes,
    } = arguments;
    generate_dataset(&output, records, error_every, payload_bytes)?;
    let identity = identify_file(&output, DEFAULT_CHUNK_BYTES)?;
    ::wasm_direct_core::tracing::info!(
        "dataset={} bytes={} sha256={}",
        output.display(),
        identity.bytes,
        hex(&identity.sha256)
    );
    Ok(())
}

fn command_manifest(arguments: ManifestArguments) -> AppResult<()> {
    let ManifestArguments {
        dataset,
        chunk_bytes,
    } = arguments;
    let identity = identify_file(&dataset, chunk_bytes)?;
    ::wasm_direct_core::tracing::info!(
        "dataset={} expected_bytes={} expected_sha256={}",
        dataset.display(),
        identity.bytes,
        hex(&identity.sha256)
    );
    Ok(())
}

fn command_result_manifest(arguments: ManifestArguments) -> AppResult<()> {
    let ManifestArguments {
        dataset,
        chunk_bytes,
    } = arguments;
    let identity = identify_result_file(&dataset, chunk_bytes)?;
    ::wasm_direct_core::tracing::info!(
        "dataset={} expected_result_bytes={} expected_result_sha256={}",
        dataset.display(),
        identity.bytes,
        hex(&identity.sha256)
    );
    Ok(())
}

fn command_schedule(arguments: ScheduleArguments) -> AppResult<()> {
    let ScheduleArguments {
        input_sha256: input_sha,
        artifact_sha256: artifact_sha,
        output,
        blocks,
    } = arguments;
    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent).map_err(|error| {
            format!("cannot create schedule directory: {error}")
        })?;
    }
    let mut seed_hash = Sha256::new();
    seed_hash.update(b"LAKEHOUSE placement crossover");
    seed_hash.update(input_sha);
    seed_hash.update(artifact_sha);
    seed_hash.update(b"ERROR");
    let seed: [u8; 32] = seed_hash.finalize().into();
    let mut random = DeterministicRandom::new(seed);
    let mut writer = create_new_writer(&output)?;
    writeln!(
        writer,
        "schema,seed_sha256,block,randomized_position,condition"
    )
    .map_err(|error| error.to_string())?;
    for block in 0..blocks {
        let mut conditions = [
            (Placement::CoLocated, Operation::ClientExecution),
            (Placement::Remote, Operation::ClientExecution),
            (Placement::CoLocated, Operation::GatewayExecution),
            (Placement::Remote, Operation::GatewayExecution),
        ];
        for index in (1..conditions.len()).rev() {
            let swap = random.bounded(index + 1);
            conditions.swap(index, swap);
        }
        for (position, (placement, operation)) in
            conditions.into_iter().enumerate()
        {
            writeln!(
                writer,
                "{},{},{},{},{}",
                SCHEMA,
                hex(&seed),
                block,
                position,
                condition_name(operation, placement)
            )
            .map_err(|error| error.to_string())?;
        }
    }
    writer.flush().map_err(|error| error.to_string())?;
    writer
        .get_ref()
        .sync_all()
        .map_err(|error| error.to_string())?;
    ::wasm_direct_core::tracing::info!(
        "schedule={} blocks={} seed_sha256={}",
        output.display(),
        blocks,
        hex(&seed)
    );
    Ok(())
}

struct DeterministicRandom {
    state: u64,
}

impl DeterministicRandom {
    fn new(seed: [u8; 32]) -> Self {
        let mut state = 0u64;
        for (shift, chunk) in (0_u32..).step_by(13).zip(seed.as_chunks::<8>().0)
        {
            state ^= u64::from_le_bytes(*chunk).rotate_left(shift);
        }
        if state == 0 {
            state = 0x9e37_79b9_7f4a_7c15;
        }
        Self { state }
    }

    fn next(&mut self) -> u64 {
        let mut value = self.state;
        value ^= value >> 12;
        value ^= value << 25;
        value ^= value >> 27;
        self.state = value;
        value.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn bounded(&mut self, upper: usize) -> usize {
        usize::try_from(self.next() % wide(upper)).unwrap_or_default()
    }
}

fn generate_dataset(
    output: &Path,
    records: usize,
    error_every: usize,
    payload_bytes: usize,
) -> AppResult<()> {
    if output.exists() {
        return Err(format!(
            "the dataset output exists already: {}",
            output.display()
        ));
    }
    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent).map_err(|error| {
            format!("cannot create dataset directory: {error}")
        })?;
    }
    let file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(output)
        .map_err(|error| {
            format!("cannot create dataset {}: {error}", output.display())
        })?;
    let mut writer = BufWriter::new(file);
    for index in 0..records {
        let level = if index % error_every == 0 {
            "ERROR"
        } else {
            "INFO"
        };
        write!(writer, "record={index:08} level={level} payload=")
            .map_err(|error| format!("dataset write failed: {error}"))?;
        let mut state = wide(index).wrapping_add(0x9e37_79b9_7f4a_7c15);
        for _ in 0..payload_bytes {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let byte = LETTERS[usize::try_from(state % wide(LETTERS.len()))
                .unwrap_or_default()];
            writer
                .write_all(&[byte])
                .map_err(|error| format!("dataset write failed: {error}"))?;
        }
        writer
            .write_all(b"\n")
            .map_err(|error| format!("dataset write failed: {error}"))?;
    }
    writer
        .flush()
        .map_err(|error| format!("dataset flush failed: {error}"))?;
    writer
        .get_ref()
        .sync_all()
        .map_err(|error| format!("dataset sync failed: {error}"))
}

fn command_holder(arguments: HolderArguments) -> AppResult<()> {
    let HolderArguments {
        listen,
        dataset,
        role,
    } = arguments;
    let listen_addr = parse_exact_endpoint(&listen, "holder listen")?;
    let node = role.node()?;
    let listener = TcpListener::bind(listen_addr)
        .map_err(|error| format!("cannot bind holder {listen}: {error}"))?;
    ::wasm_direct_core::tracing::info!(
        "holder-listening={}",
        listener.local_addr().map_err(|e| e.to_string())?
    );
    serve_holder_once(
        listener,
        HolderConfig {
            configured_listen: listen_addr.to_string(),
            dataset_path: dataset,
            node,
            expected: role.expected(),
            session: role.session,
            physical_manifest_sha256: Some(role.physical_manifest_sha256),
            chunk_bytes: role.chunk_bytes,
            timeouts: role.timeouts,
        },
    )
}

fn command_gateway(arguments: GatewayArguments) -> AppResult<()> {
    let GatewayArguments {
        listen,
        placement,
        operation,
        dataset,
        holder,
        role,
    } = arguments;
    let listen_addr = parse_exact_endpoint(&listen, "gateway listen")?;
    let node = role.node()?;
    if let Some(endpoint) = holder.as_deref() {
        parse_exact_endpoint(endpoint, "holder dial")?;
    }
    let listener = TcpListener::bind(listen_addr)
        .map_err(|error| format!("cannot bind gateway {listen}: {error}"))?;
    ::wasm_direct_core::tracing::info!(
        "gateway-listening={}",
        listener.local_addr().map_err(|e| e.to_string())?
    );
    serve_gateway_once(
        listener,
        GatewayConfig {
            placement,
            operation,
            node,
            dataset,
            holder,
            expected: role.expected(),
            session: role.session,
            physical_manifest_sha256: Some(role.physical_manifest_sha256),
            configured_listen: listen_addr.to_string(),
            chunk_bytes: role.chunk_bytes,
            timeouts: role.timeouts,
        },
    )
}

fn command_client(arguments: ClientArguments) -> AppResult<()> {
    let ClientArguments {
        gateway,
        placement,
        operation,
        expected_result_bytes,
        expected_result_sha256,
        output_dir,
        block,
        trial,
        randomized_position,
        role,
    } = arguments;
    parse_exact_endpoint(&gateway, "gateway dial")?;
    let node = role.node()?;
    let timeouts = role.timeouts;
    let config = ClientConfig {
        gateway,
        placement,
        operation,
        node,
        expected: role.expected(),
        expected_result: DatasetIdentity {
            bytes: expected_result_bytes,
            sha256: expected_result_sha256,
        },
        chunk_bytes: role.chunk_bytes,
        session: role.session,
        block,
        trial,
        randomized_position,
        diagnostic_only: false,
        physical_manifest_sha256: Some(role.physical_manifest_sha256),
        timeouts,
    };
    let fallback_start_wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("system clock precedes epoch: {error}"))?
        .as_nanos();
    let fallback_start = Instant::now();
    let fallback_config = config.clone();
    let outcome = match run_client(config) {
        Ok(outcome) => outcome,
        Err(error) => failed_client_outcome(
            &fallback_config,
            fallback_start_wall,
            fallback_start.elapsed().as_nanos(),
            &error,
        ),
    };
    write_outputs(
        &output_dir,
        ::std::slice::from_ref(&outcome.trial),
        ::std::slice::from_ref(&outcome.placement),
        "physical-role-run",
        timeouts,
    )?;
    if outcome.accepted {
        Ok(())
    } else {
        Err(format!("trial failed closed: {}", outcome.trial.status))
    }
}

fn command_campaign(arguments: CampaignArguments) -> AppResult<()> {
    let CampaignArguments {
        dataset,
        output_dir,
        trials,
        chunk_bytes,
        node_label: label,
        timeouts,
    } = arguments;
    let expected = identify_file(&dataset, chunk_bytes)?;
    let expected_result = identify_result_file(&dataset, chunk_bytes)?;
    let session = session_id();
    let conditions = [
        (Placement::CoLocated, Operation::ClientExecution),
        (Placement::Remote, Operation::ClientExecution),
        (Placement::CoLocated, Operation::GatewayExecution),
        (Placement::Remote, Operation::GatewayExecution),
    ];
    let mut records = Vec::with_capacity(trials * conditions.len());
    let mut placements = Vec::with_capacity(trials * conditions.len());
    for block in 0..trials {
        for position in 0..conditions.len() {
            let index = (position + block) % conditions.len();
            let (placement, operation) = conditions[index];
            let holder_node =
                NodeIdentity::local(format!("{label}-data-pond"))?;
            let gateway_node = NodeIdentity::local(format!("{label}-gateway"))?;
            let client_node = NodeIdentity::local(format!("{label}-client"))?;
            let (holder_endpoint, holder_handle) =
                if placement == Placement::Remote {
                    let listener =
                        TcpListener::bind("127.0.0.1:0").map_err(|error| {
                            format!("cannot bind loopback holder: {error}")
                        })?;
                    let endpoint = listener
                        .local_addr()
                        .map_err(|e| e.to_string())?
                        .to_string();
                    let path = dataset.clone();
                    let holder_session = session.clone();
                    let configured_listen = endpoint.clone();
                    let handle = thread::spawn(move || {
                        serve_holder_once(
                            listener,
                            HolderConfig {
                                configured_listen,
                                dataset_path: path,
                                node: holder_node,
                                expected,
                                session: holder_session,
                                physical_manifest_sha256: None,
                                chunk_bytes,
                                timeouts,
                            },
                        )
                    });
                    (Some(endpoint), Some(handle))
                } else {
                    (None, None)
                };
            let gateway_listener =
                TcpListener::bind("127.0.0.1:0").map_err(|error| {
                    format!("cannot bind loopback gateway: {error}")
                })?;
            let gateway_endpoint = gateway_listener
                .local_addr()
                .map_err(|e| e.to_string())?
                .to_string();
            let gateway_config = GatewayConfig {
                placement,
                operation,
                node: gateway_node,
                dataset: (placement == Placement::CoLocated)
                    .then(|| dataset.clone()),
                holder: holder_endpoint,
                expected,
                session: session.clone(),
                physical_manifest_sha256: None,
                configured_listen: gateway_endpoint.clone(),
                chunk_bytes,
                timeouts,
            };
            let gateway_handle = thread::spawn(move || {
                serve_gateway_once(gateway_listener, gateway_config)
            });
            let client_result = run_client(ClientConfig {
                gateway: gateway_endpoint,
                placement,
                operation,
                node: client_node,
                expected,
                expected_result,
                chunk_bytes,
                session: session.clone(),
                block,
                trial: block * conditions.len() + index,
                randomized_position: position,
                diagnostic_only: true,
                physical_manifest_sha256: None,
                timeouts,
            });
            let gateway_result = gateway_handle
                .join()
                .map_err(|_| "gateway thread panicked".to_owned())?;
            let holder_result = if let Some(handle) = holder_handle {
                Some(
                    handle
                        .join()
                        .map_err(|_| "holder thread panicked".to_owned())?,
                )
            } else {
                None
            };
            if let Err(error) = gateway_result {
                return Err(format!("loopback gateway failed: {error}"));
            }
            if let Some(Err(error)) = holder_result {
                return Err(format!("loopback holder failed: {error}"));
            }
            let outcome = client_result?;
            let record = outcome.trial;
            let placement_record = outcome.placement;
            if !outcome.accepted {
                return Err(format!(
                    "loopback client failed: {}",
                    record.status
                ));
            }
            let expected_status = match placement {
                Placement::CoLocated => "pass-diagnostic",
                Placement::Remote => {
                    "pass-diagnostic-with-placement-unverified"
                }
            };
            if record.status != expected_status {
                return Err(format!(
                    "loopback trial status must be {expected_status}, got {}",
                    record.status,
                ));
            }
            records.push(record);
            placements.push(placement_record);
        }
    }
    let final_identity = identify_file(&dataset, chunk_bytes)?;
    if final_identity != expected {
        return Err(
            "campaign post-manifest differs from pre-manifest".to_owned()
        );
    }
    write_outputs(
        &output_dir,
        &records,
        &placements,
        "loopback-protocol-validation",
        timeouts,
    )?;
    ::wasm_direct_core::tracing::info!(
        "session={} trials={} output={}",
        session,
        records.len(),
        output_dir.display()
    );
    Ok(())
}

fn session_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("session-{nanos}-{}", ::std::process::id())
}

fn write_outputs(
    output_dir: &Path,
    trials: &[TrialRecord],
    placements: &[PlacementRecord],
    scope: &str,
    timeouts: Timeouts,
) -> AppResult<()> {
    fs::create_dir_all(output_dir)
        .map_err(|error| format!("cannot create output directory: {error}"))?;
    let trials_path = output_dir.join("trials.csv");
    let placements_path = output_dir.join("placements.csv");
    let environment_path = output_dir.join("environment.txt");
    let completion_path = output_dir.join("complete.marker");
    for path in [
        &trials_path,
        &placements_path,
        &environment_path,
        &completion_path,
    ] {
        if path.exists() {
            return Err(format!(
                "the output exists already: {}",
                path.display()
            ));
        }
    }
    let nonce = format!(
        "{}.{}",
        ::std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    );
    let trials_temp = output_dir.join(format!(".trials.csv.{nonce}.tmp"));
    let placements_temp =
        output_dir.join(format!(".placements.csv.{nonce}.tmp"));
    let environment_temp =
        output_dir.join(format!(".environment.txt.{nonce}.tmp"));
    let completion_temp =
        output_dir.join(format!(".complete.marker.{nonce}.tmp"));
    write_trials(&trials_temp, trials)?;
    write_placements(&placements_temp, placements)?;
    write_environment(&environment_temp, scope, trials, timeouts)?;
    fs::rename(&trials_temp, &trials_path)
        .map_err(|error| format!("cannot publish trials.csv: {error}"))?;
    fs::rename(&placements_temp, &placements_path)
        .map_err(|error| format!("cannot publish placements.csv: {error}"))?;
    fs::rename(&environment_temp, &environment_path)
        .map_err(|error| format!("cannot publish environment.txt: {error}"))?;
    sync_directory(output_dir)?;
    let mut completion = create_new_writer(&completion_temp)?;
    writeln!(completion, "schema={SCHEMA}")
        .map_err(|error| error.to_string())?;
    writeln!(completion, "records={}", trials.len())
        .map_err(|error| error.to_string())?;
    writeln!(
        completion,
        "all_accepted={}",
        trials
            .iter()
            .all(|trial| !trial.status.starts_with("fail:"))
    )
    .map_err(|error| error.to_string())?;
    completion.flush().map_err(|error| error.to_string())?;
    completion
        .get_ref()
        .sync_all()
        .map_err(|error| error.to_string())?;
    drop(completion);
    fs::rename(&completion_temp, &completion_path).map_err(|error| {
        format!("cannot publish completion marker: {error}")
    })?;
    sync_directory(output_dir)?;
    Ok(())
}

fn sync_directory(path: &Path) -> AppResult<()> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| {
            format!("cannot sync output directory {}: {error}", path.display())
        })
}

fn create_new_writer(path: &Path) -> AppResult<BufWriter<File>> {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .map(BufWriter::new)
        .map_err(|error| format!("cannot create {}: {error}", path.display()))
}

fn write_trials(path: &Path, records: &[TrialRecord]) -> AppResult<()> {
    let mut writer = create_new_writer(path)?;
    writeln!(writer, "schema,session,block,trial,randomized_position,condition,placement_record_id,data_placement,data_operation_placement,start_unix_ns,elapsed_ns,dataset_bytes,dataset_sha256,expected_result_bytes,expected_result_sha256,result_bytes,result_sha256,holder_gateway_sender_payload_bytes,holder_gateway_sender_wire_bytes,holder_gateway_sender_frames,holder_gateway_receiver_payload_bytes,holder_gateway_receiver_wire_bytes,holder_gateway_receiver_frames,gateway_client_sender_payload_bytes,gateway_client_sender_wire_bytes,gateway_client_sender_frames,gateway_client_receiver_payload_bytes,gateway_client_receiver_wire_bytes,gateway_client_receiver_frames,holder_gateway_endpoint_applicable,holder_gateway_configured_listener,holder_gateway_dialed_endpoint,holder_gateway_sender_local,holder_gateway_sender_peer,holder_gateway_receiver_local,holder_gateway_receiver_peer,holder_gateway_endpoint_equal,gateway_client_endpoint_applicable,gateway_client_configured_listener,gateway_client_dialed_endpoint,gateway_client_sender_local,gateway_client_sender_peer,gateway_client_receiver_local,gateway_client_receiver_peer,gateway_client_endpoint_equal,additional_storage_hop,in_storage_node_predicate,byte_conservation,hash_conservation,result_oracle_conservation,endpoint_conservation,fingerprint_consistent,physical_manifest_sha256,validated,status")
        .map_err(|error| error.to_string())?;
    for row in records {
        let mut fields = vec![
            csv(SCHEMA),
            csv(&row.session),
            row.block.to_string(),
            row.trial.to_string(),
            row.randomized_position.to_string(),
            csv(&row.condition),
            csv(&row.placement_record_id),
            row.placement.as_str().to_owned(),
            row.operation.as_str().to_owned(),
            row.start_unix_ns.to_string(),
            row.elapsed_ns.to_string(),
            row.dataset.bytes.to_string(),
            hex(&row.dataset.sha256),
            row.expected_result.bytes.to_string(),
            hex(&row.expected_result.sha256),
            row.result_bytes.to_string(),
            hex(&row.result_sha256),
        ];
        append_counter_fields(&mut fields, row.holder_gateway_sender);
        append_counter_fields(&mut fields, row.holder_gateway_receiver);
        append_counter_fields(&mut fields, row.gateway_client_sender);
        append_counter_fields(&mut fields, row.gateway_client_receiver);
        append_endpoint_fields(&mut fields, &row.holder_gateway_endpoints);
        append_endpoint_fields(&mut fields, &row.gateway_client_endpoints);
        fields.extend([
            row.additional_storage_hop.to_string(),
            row.in_storage_node_predicate.as_str().to_owned(),
            row.byte_conservation.to_string(),
            row.hash_conservation.to_string(),
            row.result_oracle_conservation.to_string(),
            row.endpoint_conservation.to_string(),
            row.fingerprint_consistent.to_string(),
            optional_hash_text(row.physical_manifest_sha256),
            row.validated.to_string(),
            csv(&row.status),
        ]);
        writeln!(writer, "{}", fields.join(","))
            .map_err(|error| error.to_string())?;
    }
    writer.flush().map_err(|error| error.to_string())?;
    writer
        .get_ref()
        .sync_all()
        .map_err(|error| error.to_string())
}

fn write_placements(path: &Path, records: &[PlacementRecord]) -> AppResult<()> {
    let mut writer = create_new_writer(path)?;
    writeln!(writer, "schema,placement_record_id,condition,data_placement,data_operation_placement,dataset_bytes,dataset_sha256,data_node_label,data_node_fingerprint,gateway_node_label,gateway_node_fingerprint,client_node_label,client_node_fingerprint,data_gateway_same_physical_node,data_execution_same_physical_node,additional_storage_hop,in_storage_node_predicate,fingerprint_consistent,physical_manifest_sha256,holder_gateway_endpoint_applicable,holder_gateway_configured_listener,holder_gateway_dialed_endpoint,holder_gateway_sender_local,holder_gateway_sender_peer,holder_gateway_receiver_local,holder_gateway_receiver_peer,holder_gateway_endpoint_equal,gateway_client_endpoint_applicable,gateway_client_configured_listener,gateway_client_dialed_endpoint,gateway_client_sender_local,gateway_client_sender_peer,gateway_client_receiver_local,gateway_client_receiver_peer,gateway_client_endpoint_equal,gateway_endpoint,data_endpoint,validated")
        .map_err(|error| error.to_string())?;
    for row in records {
        let mut fields = vec![
            csv(SCHEMA),
            csv(&row.record_id),
            csv(&row.condition),
            row.placement.as_str().to_owned(),
            row.operation.as_str().to_owned(),
            row.dataset.bytes.to_string(),
            hex(&row.dataset.sha256),
            csv(&row.data_node.label),
            hex(&row.data_node.fingerprint),
            csv(&row.gateway_node.label),
            hex(&row.gateway_node.fingerprint),
            csv(&row.client_node.label),
            hex(&row.client_node.fingerprint),
            row.data_gateway_same_physical_node.to_string(),
            row.data_execution_same_physical_node.to_string(),
            row.additional_storage_hop.to_string(),
            row.in_storage_node_predicate.as_str().to_owned(),
            row.fingerprint_consistent.to_string(),
            optional_hash_text(row.physical_manifest_sha256),
        ];
        append_endpoint_fields(&mut fields, &row.holder_gateway_endpoints);
        append_endpoint_fields(&mut fields, &row.gateway_client_endpoints);
        fields.extend([
            csv(&row.gateway_endpoint),
            csv(&row.data_endpoint),
            row.validated.to_string(),
        ]);
        writeln!(writer, "{}", fields.join(","))
            .map_err(|error| error.to_string())?;
    }
    writer.flush().map_err(|error| error.to_string())?;
    writer
        .get_ref()
        .sync_all()
        .map_err(|error| error.to_string())
}

fn append_counter_fields(fields: &mut Vec<String>, counters: StreamCounters) {
    fields.push(counters.payload_bytes.to_string());
    fields.push(counters.wire_bytes.to_string());
    fields.push(counters.frames.to_string());
}

fn append_endpoint_fields(fields: &mut Vec<String>, endpoints: &LinkEndpoints) {
    fields.push(endpoints.applicable.to_string());
    fields.push(csv(&endpoints.configured_listener));
    fields.push(csv(&endpoints.dialed_endpoint));
    fields.push(csv(&endpoints.sender_local));
    fields.push(csv(&endpoints.sender_peer));
    fields.push(csv(&endpoints.receiver_local));
    fields.push(csv(&endpoints.receiver_peer));
    fields.push(endpoints.endpoint_equal.to_string());
}

fn optional_hash_text(value: Option<[u8; 32]>) -> String {
    value
        .map(|hash| hex(&hash))
        .unwrap_or_else(|| "none".to_owned())
}

fn write_environment(
    path: &Path,
    scope: &str,
    trials: &[TrialRecord],
    timeouts: Timeouts,
) -> AppResult<()> {
    let mut writer = create_new_writer(path)?;
    writeln!(writer, "schema={SCHEMA}").map_err(|e| e.to_string())?;
    writeln!(writer, "scope={scope}").map_err(|e| e.to_string())?;
    writeln!(
        writer,
        "validated={}",
        trials.iter().all(|trial| trial.validated)
    )
    .map_err(|e| e.to_string())?;
    let mut manifest_digests = trials
        .iter()
        .map(|trial| optional_hash_text(trial.physical_manifest_sha256))
        .collect::<Vec<_>>();
    manifest_digests.sort();
    manifest_digests.dedup();
    writeln!(
        writer,
        "physical_manifest_sha256={}",
        manifest_digests.join(",")
    )
    .map_err(|e| e.to_string())?;
    writeln!(
        writer,
        "fingerprint_consistent={}",
        trials.iter().all(|trial| trial.fingerprint_consistent)
    )
    .map_err(|e| e.to_string())?;
    writeln!(writer, "os={}", wasm_direct_example_base::OS)
        .map_err(|e| e.to_string())?;
    writeln!(writer, "arch={}", wasm_direct_example_base::ARCH)
        .map_err(|e| e.to_string())?;
    writeln!(writer, "family={}", wasm_direct_example_base::FAMILY)
        .map_err(|e| e.to_string())?;
    writeln!(
        writer,
        "available_parallelism={}",
        thread::available_parallelism()
            .map(|v| v.get())
            .unwrap_or(0)
    )
    .map_err(|e| e.to_string())?;
    writeln!(writer, "tcp_nodelay=true").map_err(|e| e.to_string())?;
    writeln!(writer, "socket_timeout_seconds={}", timeouts.socket_seconds)
        .map_err(|e| e.to_string())?;
    writeln!(
        writer,
        "connect_timeout_seconds={}",
        timeouts.connect_seconds
    )
    .map_err(|e| e.to_string())?;
    writeln!(
        writer,
        "accept_deadline_seconds={}",
        timeouts.accept_seconds
    )
    .map_err(|e| e.to_string())?;
    writeln!(
        writer,
        "wire_definition=length-prefix-plus-payload-plus-zero-length-marker"
    )
    .map_err(|e| e.to_string())?;
    for (key, file) in [
        ("kernel", "/proc/version"),
        ("os_release", "/etc/os-release"),
        ("cpu_online", "/sys/devices/system/cpu/online"),
        ("numa_online", "/sys/devices/system/node/online"),
    ] {
        let value = fs::read_to_string(file)
            .unwrap_or_else(|error| format!("unavailable:{error}"));
        writeln!(writer, "{key}={}", value.trim().replace('\n', " | "))
            .map_err(|e| e.to_string())?;
    }
    let mut interfaces = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let speed = fs::read_to_string(entry.path().join("speed"))
                .unwrap_or_else(|_| "unknown".to_owned())
                .trim()
                .to_owned();
            interfaces.push(format!("{name}:{speed}Mb/s"));
        }
    }
    interfaces.sort();
    writeln!(writer, "network_interfaces={}", interfaces.join(","))
        .map_err(|e| e.to_string())?;
    writer.flush().map_err(|e| e.to_string())?;
    writer.get_ref().sync_all().map_err(|e| e.to_string())
}

fn csv(value: &str) -> String {
    if value
        .chars()
        .any(|character| matches!(character, ',' | '"' | '\n' | '\r'))
    {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_owned()
    }
}

/// Widens a byte count into the 64-bit counters the protocol carries.
#[allow(
    clippy::as_conversions,
    reason = "a `usize` spans at most 64 bits on every target the experiment runs on"
)]
const fn wide(count: usize) -> u64 {
    count as u64
}

/// Widens a 32-bit length the protocol carries into a byte count.
#[allow(
    clippy::as_conversions,
    reason = "a `usize` spans at least 32 bits on every target the experiment runs on"
)]
const fn narrow(len: u32) -> usize {
    len as usize
}

/// The 32-bit frame size the protocol carries for `chunk_bytes`.
fn frame_bytes(chunk_bytes: usize) -> AppResult<u32> {
    u32::try_from(chunk_bytes)
        .map_err(|_| format!("--chunk-bytes {chunk_bytes} exceeds 32 bits"))
}

/// Spells `bytes` as lowercase hexadecimal.
fn hex(bytes: &[u8]) -> String {
    ::hex::encode(bytes)
}
