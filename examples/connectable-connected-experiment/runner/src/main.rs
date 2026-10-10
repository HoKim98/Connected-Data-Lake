//! The Connectable-to-Connected placement experiment: a data holder, a
//! gateway and a client exchange one dataset over TCP under every placement
//! and operation condition, and each trial records its byte counters and its
//! timing.

mod consts;

use std::{
    fs::{self, File, OpenOptions},
    io::{BufReader, BufWriter, Read, Write},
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
        wasm_direct_example_base::target(
            target_dir.as_deref().unwrap_or(Path::new("target")),
        )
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
    /// Writes a generated log dataset and logs its identity.
    Generate(GenerateArguments),
    /// Logs the byte count and the SHA-256 of a dataset.
    Manifest(ManifestArguments),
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

/// Options of the `manifest` command.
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

/// Parses `value` as a canonical non-negative integer: digits alone, with
/// a leading zero in the single spelling `0`.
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
        return Err("requires a positive integer".to_owned());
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

/// Where the data sits relative to the gateway.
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
            _ => Err(format!("unknown placement code {code}")),
        }
    }
}

/// Where the operation runs.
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
            _ => Err(format!("unknown operation code {code}")),
        }
    }
}

/// Answers the name of the condition `operation` and `placement` form.
fn condition_name(operation: Operation, placement: Placement) -> String {
    format!("{}--{}", operation.as_str(), placement.as_str())
}

/// The byte count and the SHA-256 of one dataset file.
#[derive(Copy, Clone, Debug)]
struct DatasetIdentity {
    bytes: u64,
    sha256: [u8; 32],
}

/// Reads the dataset at `path` in reads of `chunk_bytes` and answers its
/// byte count and its SHA-256.
fn identify_file(
    path: &Path,
    chunk_bytes: usize,
) -> AppResult<DatasetIdentity> {
    let file = File::open(path).map_err(|error| {
        format!("opening dataset {} failed: {error}", path.display())
    })?;
    let mut reader = BufReader::with_capacity(chunk_bytes, file);
    let mut buffer = vec![0u8; chunk_bytes];
    let mut bytes = 0u64;
    let mut state = Sha256::new();
    loop {
        let count = reader.read(&mut buffer).map_err(|error| {
            format!("reading dataset {} failed: {error}", path.display())
        })?;
        if count == 0 {
            break;
        }
        bytes = bytes.saturating_add(wide(count));
        state.update(&buffer[..count]);
    }
    Ok(DatasetIdentity {
        bytes,
        sha256: state.finalize().into(),
    })
}

/// A TCP stream that counts the bytes it reads and writes.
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
            .map_err(|error| format!("setting TCP_NODELAY failed: {error}"))?;
        stream
            .set_read_timeout(Some(socket))
            .map_err(|error| format!("setting read timeout failed: {error}"))?;
        stream.set_write_timeout(Some(socket)).map_err(|error| {
            format!("setting write timeout failed: {error}")
        })?;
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
        self.read_wire = self.read_wire.saturating_add(wide(bytes.len()));
        Ok(())
    }

    fn write_all(&mut self, bytes: &[u8]) -> AppResult<()> {
        self.stream
            .write_all(bytes)
            .map_err(|error| format!("TCP write failed: {error}"))?;
        self.write_wire = self.write_wire.saturating_add(wide(bytes.len()));
        Ok(())
    }

    fn flush(&mut self) -> AppResult<()> {
        self.stream
            .flush()
            .map_err(|error| format!("TCP flush failed: {error}"))
    }
}

/// Connects to the `role` at `address` within the connect timeout.
fn connect_metered(
    address: SocketAddr,
    role: &str,
    timeouts: Timeouts,
) -> AppResult<MeteredTcp> {
    let stream = TcpStream::connect_timeout(
        &address,
        Duration::from_secs(timeouts.connect_seconds),
    )
    .map_err(|error| {
        format!("connecting to {role} {address} failed: {error}")
    })?;
    MeteredTcp::new(stream, timeouts)
}

/// Accepts one peer of `listener` within the accept deadline.
fn accept_with_deadline(
    listener: &TcpListener,
    role: &str,
    timeouts: Timeouts,
) -> AppResult<TcpStream> {
    listener.set_nonblocking(true).map_err(|error| {
        format!("making the {role} listener nonblocking failed: {error}")
    })?;
    let seconds = timeouts.accept_seconds;
    let deadline = Instant::now() + Duration::from_secs(seconds);
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).map_err(|error| {
                    format!(
                        "making the accepted {role} socket blocking failed: \
                         {error}"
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

/// Parses `value` as an exact unicast endpoint.
fn parse_exact_endpoint(value: &str, label: &str) -> AppResult<SocketAddr> {
    let address = value.parse::<SocketAddr>().map_err(|error| {
        format!("{label} endpoint {value:?} fails to parse: {error}")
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

/// Reads one protocol tag and stops on any tag other than `expected`.
fn read_magic(stream: &mut MeteredTcp, expected: &[u8; 8]) -> AppResult<()> {
    let observed = read_array::<8>(stream)?;
    if &observed != expected {
        return Err(format!("unexpected protocol tag {observed:?}"));
    }
    Ok(())
}

/// Writes one protocol tag and the protocol version.
fn write_opening(stream: &mut MeteredTcp, magic: &[u8; 8]) -> AppResult<()> {
    stream.write_all(magic)?;
    write_u32(stream, PROTOCOL_VERSION)
}

/// Reads one protocol tag and the protocol version.
fn read_opening(stream: &mut MeteredTcp, magic: &[u8; 8]) -> AppResult<()> {
    read_magic(stream, magic)?;
    match read_u32(stream)? {
        PROTOCOL_VERSION => Ok(()),
        version => Err(format!("peer speaks protocol version {version}")),
    }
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

/// Writes one length-prefixed string.
fn write_string(stream: &mut MeteredTcp, value: &str) -> AppResult<()> {
    let len = u32::try_from(value.len())
        .map_err(|_| "protocol string exceeds 32 bits of length".to_owned())?;
    write_u32(stream, len)?;
    stream.write_all(value.as_bytes())
}

/// Reads one length-prefixed string of at most `MAX_STRING_BYTES`.
fn read_string(stream: &mut MeteredTcp) -> AppResult<String> {
    let len = narrow(read_u32(stream)?);
    if len > MAX_STRING_BYTES {
        return Err(format!(
            "protocol string exceeds {MAX_STRING_BYTES} bytes"
        ));
    }
    let mut value = vec![0u8; len];
    stream.read_exact(&mut value)?;
    String::from_utf8(value).map_err(|error| {
        format!("protocol string holds invalid UTF-8: {error}")
    })
}

/// The bytes one side of a link moved.
#[derive(Copy, Clone, Debug, Default)]
struct StreamCounters {
    payload_bytes: u64,
    wire_bytes: u64,
    frames: u64,
}

/// Writes the counters of one link side.
fn write_counters(
    stream: &mut MeteredTcp,
    counters: StreamCounters,
) -> AppResult<()> {
    write_u64(stream, counters.payload_bytes)?;
    write_u64(stream, counters.wire_bytes)?;
    write_u64(stream, counters.frames)
}

/// Reads the counters of one link side.
fn read_counters(stream: &mut MeteredTcp) -> AppResult<StreamCounters> {
    Ok(StreamCounters {
        payload_bytes: read_u64(stream)?,
        wire_bytes: read_u64(stream)?,
        frames: read_u64(stream)?,
    })
}

/// Writes a stream as length-prefixed frames of at most `chunk_bytes`,
/// closed by a zero-length frame.
struct FrameWriter<'a> {
    stream: &'a mut MeteredTcp,
    buffer: Vec<u8>,
    chunk_bytes: usize,
    payload_bytes: u64,
    frames: u64,
    start_wire: u64,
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
        }
    }

    fn push(&mut self, mut bytes: &[u8]) -> AppResult<()> {
        self.payload_bytes =
            self.payload_bytes.saturating_add(wide(bytes.len()));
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
            .map_err(|_| "frame exceeds 32 bits of length".to_owned())?;
        write_u32(self.stream, len)?;
        self.stream.write_all(&self.buffer)?;
        self.frames = self.frames.saturating_add(1);
        self.buffer.clear();
        Ok(())
    }

    fn finish(mut self) -> AppResult<StreamCounters> {
        self.flush_frame()?;
        write_u32(self.stream, 0)?;
        self.stream.flush()?;
        Ok(StreamCounters {
            payload_bytes: self.payload_bytes,
            wire_bytes: self.stream.write_wire - self.start_wire,
            frames: self.frames,
        })
    }
}

/// Reads length-prefixed frames of at most `max_frame` bytes up to the
/// zero-length frame and hands each payload to `consume`.
fn read_frames(
    stream: &mut MeteredTcp,
    max_frame: usize,
    mut consume: impl FnMut(&[u8]) -> AppResult<()>,
) -> AppResult<StreamCounters> {
    let start_wire = stream.read_wire;
    let mut payload_bytes = 0u64;
    let mut frames = 0u64;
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
        payload_bytes = payload_bytes.saturating_add(wide(len));
        frames = frames.saturating_add(1);
        consume(&buffer[..len])?;
    }
    Ok(StreamCounters {
        payload_bytes,
        wire_bytes: stream.read_wire - start_wire,
        frames,
    })
}

/// Splits a stream into lines and passes on the lines that carry `ERROR`.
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
        let mut consumed = 0usize;
        for (index, byte) in self.pending.iter().enumerate() {
            if *byte == b'\n' {
                let line = &self.pending[consumed..=index];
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
        if contains_literal(&self.pending, b"ERROR") {
            emit(&self.pending)?;
        }
        self.pending.clear();
        Ok(())
    }
}

/// Answers whether `haystack` holds `needle`.
fn contains_literal(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// What a data holder announces ahead of its frames.
#[derive(Clone, Debug)]
struct HolderHeader {
    node: String,
    dataset_bytes: u64,
    listener: String,
}

/// The data stream a remote gateway reads from its data holder.
struct RemoteSource {
    stream: MeteredTcp,
    header: HolderHeader,
    chunk_bytes: usize,
}

impl RemoteSource {
    fn connect(
        endpoint: &str,
        gateway: &str,
        chunk_bytes: usize,
        session: &str,
        timeouts: Timeouts,
    ) -> AppResult<Self> {
        let socket = endpoint.parse::<SocketAddr>().map_err(|error| {
            format!("holder endpoint {endpoint:?} fails to parse: {error}")
        })?;
        let mut stream = connect_metered(socket, "holder", timeouts)?;
        write_opening(&mut stream, HOLDER_MAGIC)?;
        write_string(&mut stream, session)?;
        write_string(&mut stream, gateway)?;
        write_u32(&mut stream, frame_bytes(chunk_bytes)?)?;
        stream.flush()?;
        read_opening(&mut stream, RESPONSE_MAGIC)?;
        let header = HolderHeader {
            node: read_string(&mut stream)?,
            dataset_bytes: read_u64(&mut stream)?,
            listener: read_string(&mut stream)?,
        };
        Ok(Self {
            stream,
            header,
            chunk_bytes,
        })
    }

    fn stream(
        mut self,
        consume: impl FnMut(&[u8]) -> AppResult<()>,
    ) -> AppResult<InputResult> {
        let gateway_receiver =
            read_frames(&mut self.stream, self.chunk_bytes, consume)?;
        read_magic(&mut self.stream, TERMINAL_MAGIC)?;
        let holder_sender = read_counters(&mut self.stream)?;
        let status = read_u8(&mut self.stream)?;
        let message = read_string(&mut self.stream)?;
        if status != 1 {
            return Err(format!("holder failed: {message}"));
        }
        Ok(InputResult {
            dataset_bytes: self.header.dataset_bytes,
            holder_gateway_sender: holder_sender,
            holder_gateway_receiver: gateway_receiver,
        })
    }
}

/// Where one gateway reads its data from.
enum Source<'a> {
    /// The frames of a data holder.
    Remote(RemoteSource),
    /// A co-located dataset file.
    Local(&'a Path),
}

impl Source<'_> {
    /// Reads the whole input in pieces of at most `chunk_bytes` and hands
    /// each piece to `consume`.
    fn stream(
        self,
        chunk_bytes: usize,
        consume: impl FnMut(&[u8]) -> AppResult<()>,
    ) -> AppResult<InputResult> {
        match self {
            Self::Remote(source) => source.stream(consume),
            Self::Local(path) => stream_local_input(path, chunk_bytes, consume),
        }
    }
}

/// The input one gateway read and the counters of its holder link.
#[derive(Clone, Debug)]
struct InputResult {
    dataset_bytes: u64,
    holder_gateway_sender: StreamCounters,
    holder_gateway_receiver: StreamCounters,
}

/// Reads the co-located dataset at `path` in reads of `chunk_bytes` and hands
/// each read to `consume`.
fn stream_local_input(
    path: &Path,
    chunk_bytes: usize,
    mut consume: impl FnMut(&[u8]) -> AppResult<()>,
) -> AppResult<InputResult> {
    let file = File::open(path).map_err(|error| {
        format!(
            "opening co-located dataset {} failed: {error}",
            path.display()
        )
    })?;
    let mut reader = BufReader::with_capacity(chunk_bytes, file);
    let mut buffer = vec![0u8; chunk_bytes];
    let mut bytes = 0u64;
    loop {
        let count = reader.read(&mut buffer).map_err(|error| {
            format!("reading co-located dataset failed: {error}")
        })?;
        if count == 0 {
            break;
        }
        bytes = bytes.saturating_add(wide(count));
        consume(&buffer[..count])?;
    }
    Ok(InputResult {
        dataset_bytes: bytes,
        holder_gateway_sender: StreamCounters::default(),
        holder_gateway_receiver: StreamCounters::default(),
    })
}

/// The settings of one gateway.
#[derive(Clone, Debug)]
struct GatewayConfig {
    placement: Placement,
    operation: Operation,
    node: String,
    dataset: Option<PathBuf>,
    holder: Option<String>,
    session: String,
    chunk_bytes: usize,
    timeouts: Timeouts,
}

/// What a gateway reports after its frames.
#[derive(Clone, Debug)]
struct GatewayTerminal {
    input_bytes: u64,
    result_bytes: u64,
    holder_gateway_sender: StreamCounters,
    holder_gateway_receiver: StreamCounters,
    gateway_client_sender: StreamCounters,
}

/// The settings of one data holder.
#[derive(Clone, Debug)]
struct HolderConfig {
    configured_listen: String,
    dataset_path: PathBuf,
    node: String,
    chunk_bytes: usize,
    timeouts: Timeouts,
}

/// Serves the dataset to the one gateway `listener` accepts.
fn serve_holder_once(
    listener: TcpListener,
    config: HolderConfig,
) -> AppResult<()> {
    let socket = accept_with_deadline(&listener, "holder", config.timeouts)?;
    let mut stream = MeteredTcp::new(socket, config.timeouts)?;
    read_opening(&mut stream, HOLDER_MAGIC)?;
    let _session = read_string(&mut stream)?;
    let _gateway = read_string(&mut stream)?;
    let _requested_chunk = read_u32(&mut stream)?;
    let file = File::open(&config.dataset_path).map_err(|error| {
        format!("holder opening its dataset failed: {error}")
    })?;
    let dataset_bytes = file
        .metadata()
        .map_err(|error| {
            format!("holder reading its metadata failed: {error}")
        })?
        .len();
    write_opening(&mut stream, RESPONSE_MAGIC)?;
    write_string(&mut stream, &config.node)?;
    write_u64(&mut stream, dataset_bytes)?;
    write_string(&mut stream, &config.configured_listen)?;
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
    let counters = writer.finish()?;
    stream.write_all(TERMINAL_MAGIC)?;
    write_counters(&mut stream, counters)?;
    write_u8(&mut stream, 1)?;
    write_string(&mut stream, "success")?;
    stream.flush()
}

/// Serves the one client `listener` accepts under the gateway's condition.
fn serve_gateway_once(
    listener: TcpListener,
    config: GatewayConfig,
) -> AppResult<()> {
    let gateway_endpoint = listener
        .local_addr()
        .map_err(|error| {
            format!("reading the gateway endpoint failed: {error}")
        })?
        .to_string();
    let socket = accept_with_deadline(&listener, "gateway", config.timeouts)?;
    let mut client = MeteredTcp::new(socket, config.timeouts)?;
    read_opening(&mut client, CLIENT_MAGIC)?;
    let _session = read_string(&mut client)?;
    let _client = read_string(&mut client)?;
    let _requested_chunk = read_u32(&mut client)?;

    let source = match (
        config.placement,
        config.holder.as_deref(),
        config.dataset.as_deref(),
    ) {
        (Placement::Remote, Some(holder), _) => {
            Source::Remote(RemoteSource::connect(
                holder,
                &config.node,
                config.chunk_bytes,
                &config.session,
                config.timeouts,
            )?)
        }
        (Placement::CoLocated, _, Some(path)) => Source::Local(path),
        (Placement::Remote, None, _) => {
            return Err("a remote gateway takes a holder endpoint".to_owned());
        }
        (Placement::CoLocated, _, None) => {
            return Err("a co-located gateway takes a dataset path".to_owned());
        }
    };
    let (data_node, dataset_bytes, data_endpoint) = match &source {
        Source::Remote(remote) => (
            remote.header.node.clone(),
            remote.header.dataset_bytes,
            remote.header.listener.clone(),
        ),
        Source::Local(path) => (
            config.node.clone(),
            fs::metadata(path)
                .map_err(|error| {
                    format!(
                        "reading co-located dataset metadata failed: {error}"
                    )
                })?
                .len(),
            format!("local-file:{}", path.display()),
        ),
    };

    write_opening(&mut client, RESPONSE_MAGIC)?;
    write_u8(&mut client, config.placement.code())?;
    write_u8(&mut client, config.operation.code())?;
    write_string(&mut client, &config.node)?;
    write_string(&mut client, &data_node)?;
    write_u64(&mut client, dataset_bytes)?;
    write_string(&mut client, &gateway_endpoint)?;
    write_string(&mut client, &data_endpoint)?;

    let (input, client_counters) = {
        let mut output = FrameWriter::new(&mut client, config.chunk_bytes);
        let input = match config.operation {
            Operation::ClientExecution => {
                source.stream(config.chunk_bytes, |chunk| output.push(chunk))?
            }
            Operation::GatewayExecution => {
                let mut filter = LineFilter::new();
                let input = source.stream(config.chunk_bytes, |chunk| {
                    filter.push(chunk, |line| output.push(line))
                })?;
                filter.finish(|line| output.push(line))?;
                input
            }
        };
        (input, output.finish()?)
    };
    write_gateway_terminal(
        &mut client,
        &GatewayTerminal {
            input_bytes: input.dataset_bytes,
            result_bytes: client_counters.payload_bytes,
            holder_gateway_sender: input.holder_gateway_sender,
            holder_gateway_receiver: input.holder_gateway_receiver,
            gateway_client_sender: client_counters,
        },
    )?;
    client.flush()?;
    read_magic(&mut client, ACK_MAGIC)?;
    let ack_status = read_u8(&mut client)?;
    let ack_message = read_string(&mut client)?;
    if ack_status != 1 {
        return Err(format!("client ended the trial: {ack_message}"));
    }
    Ok(())
}

/// Writes what a gateway reports after its frames.
fn write_gateway_terminal(
    stream: &mut MeteredTcp,
    terminal: &GatewayTerminal,
) -> AppResult<()> {
    stream.write_all(TERMINAL_MAGIC)?;
    write_u64(stream, terminal.input_bytes)?;
    write_u64(stream, terminal.result_bytes)?;
    write_counters(stream, terminal.holder_gateway_sender)?;
    write_counters(stream, terminal.holder_gateway_receiver)?;
    write_counters(stream, terminal.gateway_client_sender)?;
    write_u8(stream, 1)?;
    write_string(stream, "success")
}

/// Reads what a gateway reports after its frames.
fn read_gateway_terminal(
    stream: &mut MeteredTcp,
) -> AppResult<GatewayTerminal> {
    read_magic(stream, TERMINAL_MAGIC)?;
    let terminal = GatewayTerminal {
        input_bytes: read_u64(stream)?,
        result_bytes: read_u64(stream)?,
        holder_gateway_sender: read_counters(stream)?,
        holder_gateway_receiver: read_counters(stream)?,
        gateway_client_sender: read_counters(stream)?,
    };
    let status = read_u8(stream)?;
    let message = read_string(stream)?;
    if status != 1 {
        return Err(format!("gateway failed: {message}"));
    }
    Ok(terminal)
}

/// The nodes and endpoints one trial ran on.
#[derive(Clone, Debug)]
struct PlacementRecord {
    session: String,
    condition: String,
    placement: Placement,
    operation: Operation,
    dataset_bytes: u64,
    data_node: String,
    gateway_node: String,
    client_node: String,
    gateway_endpoint: String,
    data_endpoint: String,
    additional_storage_hop: bool,
}

/// The timing and the byte counters of one trial.
#[derive(Clone, Debug)]
struct TrialRecord {
    session: String,
    block: usize,
    trial: usize,
    randomized_position: usize,
    condition: String,
    placement: Placement,
    operation: Operation,
    start_unix_ns: u128,
    elapsed_ns: u128,
    dataset_bytes: u64,
    result_bytes: u64,
    holder_gateway_sender: StreamCounters,
    holder_gateway_receiver: StreamCounters,
    gateway_client_sender: StreamCounters,
    gateway_client_receiver: StreamCounters,
    additional_storage_hop: bool,
}

/// The settings of one client.
#[derive(Clone, Debug)]
struct ClientConfig {
    gateway: String,
    node: String,
    chunk_bytes: usize,
    session: String,
    block: usize,
    trial: usize,
    randomized_position: usize,
    timeouts: Timeouts,
}

/// Runs one trial against the gateway and answers its records.
fn run_client(
    config: ClientConfig,
) -> AppResult<(TrialRecord, PlacementRecord)> {
    let gateway_addr = config
        .gateway
        .parse::<SocketAddr>()
        .map_err(|error| format!("gateway endpoint fails to parse: {error}"))?;
    let start_wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("system clock precedes epoch: {error}"))?
        .as_nanos();
    let start = Instant::now();
    let mut stream = connect_metered(gateway_addr, "gateway", config.timeouts)?;
    write_opening(&mut stream, CLIENT_MAGIC)?;
    write_string(&mut stream, &config.session)?;
    write_string(&mut stream, &config.node)?;
    write_u32(&mut stream, frame_bytes(config.chunk_bytes)?)?;
    stream.flush()?;

    read_opening(&mut stream, RESPONSE_MAGIC)?;
    let placement = Placement::from_code(read_u8(&mut stream)?)?;
    let operation = Operation::from_code(read_u8(&mut stream)?)?;
    let gateway_node = read_string(&mut stream)?;
    let data_node = read_string(&mut stream)?;
    let dataset_bytes = read_u64(&mut stream)?;
    let gateway_endpoint = read_string(&mut stream)?;
    let data_endpoint = read_string(&mut stream)?;

    let mut result_bytes = 0u64;
    let observed_client = match operation {
        Operation::ClientExecution => {
            let mut filter = LineFilter::new();
            let observed =
                read_frames(&mut stream, config.chunk_bytes, |chunk| {
                    filter.push(chunk, |line| {
                        result_bytes =
                            result_bytes.saturating_add(wide(line.len()));
                        Ok(())
                    })
                })?;
            filter.finish(|line| {
                result_bytes = result_bytes.saturating_add(wide(line.len()));
                Ok(())
            })?;
            observed
        }
        Operation::GatewayExecution => {
            read_frames(&mut stream, config.chunk_bytes, |chunk| {
                result_bytes = result_bytes.saturating_add(wide(chunk.len()));
                Ok(())
            })?
        }
    };
    let terminal = read_gateway_terminal(&mut stream)?;
    stream.write_all(ACK_MAGIC)?;
    write_u8(&mut stream, 1)?;
    write_string(&mut stream, "success")?;
    stream.flush()?;
    let elapsed_ns = start.elapsed().as_nanos();
    let condition = condition_name(operation, placement);
    let additional_storage_hop =
        terminal.holder_gateway_receiver.payload_bytes > 0;
    let placement_record = PlacementRecord {
        session: config.session.clone(),
        condition: condition.clone(),
        placement,
        operation,
        dataset_bytes,
        data_node,
        gateway_node,
        client_node: config.node,
        gateway_endpoint,
        data_endpoint,
        additional_storage_hop,
    };
    let trial = TrialRecord {
        session: config.session,
        block: config.block,
        trial: config.trial,
        randomized_position: config.randomized_position,
        condition,
        placement,
        operation,
        start_unix_ns: start_wall,
        elapsed_ns,
        dataset_bytes: terminal.input_bytes,
        result_bytes,
        holder_gateway_sender: terminal.holder_gateway_sender,
        holder_gateway_receiver: terminal.holder_gateway_receiver,
        gateway_client_sender: terminal.gateway_client_sender,
        gateway_client_receiver: observed_client,
        additional_storage_hop,
    };
    Ok((trial, placement_record))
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
        "dataset={} bytes={} sha256={}",
        dataset.display(),
        identity.bytes,
        hex(&identity.sha256)
    );
    Ok(())
}

fn command_schedule(arguments: ScheduleArguments) -> AppResult<()> {
    let ScheduleArguments {
        input_sha256,
        artifact_sha256,
        output,
        blocks,
    } = arguments;
    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent).map_err(|error| {
            format!("creating the schedule directory failed: {error}")
        })?;
    }
    let mut state = Sha256::new();
    state.update(b"LAKEHOUSE placement crossover");
    state.update(input_sha256);
    state.update(artifact_sha256);
    state.update(b"ERROR");
    let seed: [u8; 32] = state.finalize().into();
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

/// The xorshift sequence the schedule draws its shuffles from.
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

/// Writes `records` generated log lines to the new file `output`.
fn generate_dataset(
    output: &Path,
    records: usize,
    error_every: usize,
    payload_bytes: usize,
) -> AppResult<()> {
    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent).map_err(|error| {
            format!("creating the dataset directory failed: {error}")
        })?;
    }
    let file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(output)
        .map_err(|error| {
            format!("creating dataset {} failed: {error}", output.display())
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
    let listener = TcpListener::bind(listen_addr)
        .map_err(|error| format!("binding holder {listen} failed: {error}"))?;
    ::wasm_direct_core::tracing::info!(
        "holder-listening={}",
        listener.local_addr().map_err(|e| e.to_string())?
    );
    serve_holder_once(
        listener,
        HolderConfig {
            configured_listen: listen_addr.to_string(),
            dataset_path: dataset,
            node: role.node_label,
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
    if let Some(endpoint) = holder.as_deref() {
        parse_exact_endpoint(endpoint, "holder dial")?;
    }
    let listener = TcpListener::bind(listen_addr)
        .map_err(|error| format!("binding gateway {listen} failed: {error}"))?;
    ::wasm_direct_core::tracing::info!(
        "gateway-listening={}",
        listener.local_addr().map_err(|e| e.to_string())?
    );
    serve_gateway_once(
        listener,
        GatewayConfig {
            placement,
            operation,
            node: role.node_label,
            dataset,
            holder,
            session: role.session,
            chunk_bytes: role.chunk_bytes,
            timeouts: role.timeouts,
        },
    )
}

fn command_client(arguments: ClientArguments) -> AppResult<()> {
    let ClientArguments {
        gateway,
        output_dir,
        block,
        trial,
        randomized_position,
        role,
    } = arguments;
    parse_exact_endpoint(&gateway, "gateway dial")?;
    let timeouts = role.timeouts;
    let (trial, placement) = run_client(ClientConfig {
        gateway,
        node: role.node_label,
        chunk_bytes: role.chunk_bytes,
        session: role.session,
        block,
        trial,
        randomized_position,
        timeouts,
    })?;
    write_outputs(
        &output_dir,
        &[trial],
        &[placement],
        "physical-role-run",
        timeouts,
    )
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
            let (holder_endpoint, holder_handle) = if placement
                == Placement::Remote
            {
                let listener =
                    TcpListener::bind("127.0.0.1:0").map_err(|error| {
                        format!("binding the loopback holder failed: {error}")
                    })?;
                let endpoint = listener
                    .local_addr()
                    .map_err(|e| e.to_string())?
                    .to_string();
                let config = HolderConfig {
                    configured_listen: endpoint.clone(),
                    dataset_path: dataset.clone(),
                    node: format!("{label}-data-pond"),
                    chunk_bytes,
                    timeouts,
                };
                let handle =
                    thread::spawn(move || serve_holder_once(listener, config));
                (Some(endpoint), Some(handle))
            } else {
                (None, None)
            };
            let gateway_listener =
                TcpListener::bind("127.0.0.1:0").map_err(|error| {
                    format!("binding the loopback gateway failed: {error}")
                })?;
            let gateway_endpoint = gateway_listener
                .local_addr()
                .map_err(|e| e.to_string())?
                .to_string();
            let gateway_config = GatewayConfig {
                placement,
                operation,
                node: format!("{label}-gateway"),
                dataset: (placement == Placement::CoLocated)
                    .then(|| dataset.clone()),
                holder: holder_endpoint,
                session: session.clone(),
                chunk_bytes,
                timeouts,
            };
            let gateway_handle = thread::spawn(move || {
                serve_gateway_once(gateway_listener, gateway_config)
            });
            let client_result = run_client(ClientConfig {
                gateway: gateway_endpoint,
                node: format!("{label}-client"),
                chunk_bytes,
                session: session.clone(),
                block,
                trial: block * conditions.len() + index,
                randomized_position: position,
                timeouts,
            });
            gateway_handle
                .join()
                .map_err(|_| "gateway thread panicked".to_owned())?
                .map_err(|error| format!("loopback gateway failed: {error}"))?;
            if let Some(handle) = holder_handle {
                handle
                    .join()
                    .map_err(|_| "holder thread panicked".to_owned())?
                    .map_err(|error| {
                        format!("loopback holder failed: {error}")
                    })?;
            }
            let (record, placement_record) = client_result?;
            records.push(record);
            placements.push(placement_record);
        }
    }
    write_outputs(
        &output_dir,
        &records,
        &placements,
        "loopback-campaign",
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

/// Answers a session name unique to this process and moment.
fn session_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("session-{nanos}-{}", ::std::process::id())
}

/// Publishes `trials.csv`, `placements.csv`, `environment.txt` and the
/// completion marker into `output_dir`, each by one rename.
fn write_outputs(
    output_dir: &Path,
    trials: &[TrialRecord],
    placements: &[PlacementRecord],
    scope: &str,
    timeouts: Timeouts,
) -> AppResult<()> {
    fs::create_dir_all(output_dir).map_err(|error| {
        format!("creating the output directory failed: {error}")
    })?;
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
    write_environment(&environment_temp, scope, timeouts)?;
    fs::rename(&trials_temp, &trials_path)
        .map_err(|error| format!("publishing trials.csv failed: {error}"))?;
    fs::rename(&placements_temp, &placements_path).map_err(|error| {
        format!("publishing placements.csv failed: {error}")
    })?;
    fs::rename(&environment_temp, &environment_path).map_err(|error| {
        format!("publishing environment.txt failed: {error}")
    })?;
    sync_directory(output_dir)?;
    let mut completion = create_new_writer(&completion_temp)?;
    writeln!(completion, "schema={SCHEMA}")
        .map_err(|error| error.to_string())?;
    writeln!(completion, "records={}", trials.len())
        .map_err(|error| error.to_string())?;
    completion.flush().map_err(|error| error.to_string())?;
    completion
        .get_ref()
        .sync_all()
        .map_err(|error| error.to_string())?;
    drop(completion);
    fs::rename(&completion_temp, &completion_path).map_err(|error| {
        format!("publishing the completion marker failed: {error}")
    })?;
    sync_directory(output_dir)
}

/// Syncs the directory `path`.
fn sync_directory(path: &Path) -> AppResult<()> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| {
            format!(
                "syncing output directory {} failed: {error}",
                path.display()
            )
        })
}

/// Creates the new file `path` behind a buffered writer.
fn create_new_writer(path: &Path) -> AppResult<BufWriter<File>> {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .map(BufWriter::new)
        .map_err(|error| format!("creating {} failed: {error}", path.display()))
}

/// Writes one CSV row per trial into the new file `path`.
fn write_trials(path: &Path, records: &[TrialRecord]) -> AppResult<()> {
    let mut writer = create_new_writer(path)?;
    writeln!(writer, "schema,session,block,trial,randomized_position,condition,data_placement,data_operation_placement,start_unix_ns,elapsed_ns,dataset_bytes,result_bytes,holder_gateway_sender_payload_bytes,holder_gateway_sender_wire_bytes,holder_gateway_sender_frames,holder_gateway_receiver_payload_bytes,holder_gateway_receiver_wire_bytes,holder_gateway_receiver_frames,gateway_client_sender_payload_bytes,gateway_client_sender_wire_bytes,gateway_client_sender_frames,gateway_client_receiver_payload_bytes,gateway_client_receiver_wire_bytes,gateway_client_receiver_frames,additional_storage_hop")
        .map_err(|error| error.to_string())?;
    for row in records {
        let mut fields = vec![
            csv(SCHEMA),
            csv(&row.session),
            row.block.to_string(),
            row.trial.to_string(),
            row.randomized_position.to_string(),
            csv(&row.condition),
            row.placement.as_str().to_owned(),
            row.operation.as_str().to_owned(),
            row.start_unix_ns.to_string(),
            row.elapsed_ns.to_string(),
            row.dataset_bytes.to_string(),
            row.result_bytes.to_string(),
        ];
        append_counter_fields(&mut fields, row.holder_gateway_sender);
        append_counter_fields(&mut fields, row.holder_gateway_receiver);
        append_counter_fields(&mut fields, row.gateway_client_sender);
        append_counter_fields(&mut fields, row.gateway_client_receiver);
        fields.push(row.additional_storage_hop.to_string());
        writeln!(writer, "{}", fields.join(","))
            .map_err(|error| error.to_string())?;
    }
    writer.flush().map_err(|error| error.to_string())?;
    writer
        .get_ref()
        .sync_all()
        .map_err(|error| error.to_string())
}

/// Writes one CSV row per trial placement into the new file `path`.
fn write_placements(path: &Path, records: &[PlacementRecord]) -> AppResult<()> {
    let mut writer = create_new_writer(path)?;
    writeln!(writer, "schema,session,condition,data_placement,data_operation_placement,dataset_bytes,data_node_label,gateway_node_label,client_node_label,gateway_endpoint,data_endpoint,additional_storage_hop")
        .map_err(|error| error.to_string())?;
    for row in records {
        let fields = [
            csv(SCHEMA),
            csv(&row.session),
            csv(&row.condition),
            row.placement.as_str().to_owned(),
            row.operation.as_str().to_owned(),
            row.dataset_bytes.to_string(),
            csv(&row.data_node),
            csv(&row.gateway_node),
            csv(&row.client_node),
            csv(&row.gateway_endpoint),
            csv(&row.data_endpoint),
            row.additional_storage_hop.to_string(),
        ];
        writeln!(writer, "{}", fields.join(","))
            .map_err(|error| error.to_string())?;
    }
    writer.flush().map_err(|error| error.to_string())?;
    writer
        .get_ref()
        .sync_all()
        .map_err(|error| error.to_string())
}

/// Appends the payload, wire and frame counts of one link side.
fn append_counter_fields(fields: &mut Vec<String>, counters: StreamCounters) {
    fields.push(counters.payload_bytes.to_string());
    fields.push(counters.wire_bytes.to_string());
    fields.push(counters.frames.to_string());
}

/// Writes the host facts and the settings of the run into the new file
/// `path`.
fn write_environment(
    path: &Path,
    scope: &str,
    timeouts: Timeouts,
) -> AppResult<()> {
    let mut writer = create_new_writer(path)?;
    writeln!(writer, "schema={SCHEMA}").map_err(|e| e.to_string())?;
    writeln!(writer, "scope={scope}").map_err(|e| e.to_string())?;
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

/// Quotes `value` as one CSV field.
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
