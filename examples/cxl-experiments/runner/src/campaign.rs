//! The machinery the ePipe campaigns share: the tools they build, the arm
//! runs they time, the seeded schedule and input, and the summaries.

use std::{
    collections::BTreeMap,
    ffi::{CString, OsString},
    fmt,
    fs::{self, File},
    io::{self, BufWriter, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpListener},
    os::{
        fd::{AsRawFd, RawFd},
        unix::{ffi::OsStrExt, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use clap::Args;
use dynstat::TrialTimer;
use wasm_direct_core::primitive::{Primitive, ShortPrimitive, U64Primitive};

use crate::{
    Arm, Fold,
    consts::{
        self, CONFIDENCE, FOLDPIPE_BINARY, FOLDWINDOW_BINARY, GUEST_AOT,
        GUEST_MANIFEST, GUEST_MODULE, GUEST_TARGET, LANCZOS_COEFFICIENTS,
        MANIFEST, POLL_INTERVAL, READ_BYTES, RUNNER_BINARY, RUNNER_MANIFEST,
        SPLITMIX_INCREMENT, SPLITMIX_MIX_FIRST, SPLITMIX_MIX_SECOND,
        SUMMARY_HEADER,
    },
};

/// The executables and guest modules every arm runs.
#[derive(Clone, Debug)]
pub struct Tools {
    /// The shared-region runner.
    pub runner: PathBuf,
    /// The pipe and TCP fold tool.
    pub foldpipe: PathBuf,
    /// The staging-window fold tool.
    pub foldwindow: PathBuf,
    /// The guest WebAssembly module.
    pub wasm: PathBuf,
    /// The guest module the runner compiles ahead of time.
    pub aot: PathBuf,
}

impl Tools {
    /// Builds the runner, the fold tools and the guest module through
    /// `cargo` into the absolute target directory `target`, and compiles the
    /// guest module ahead of time into `work`.
    pub fn build(cargo: &Path, target: &Path, work: &Path) -> io::Result<Self> {
        use wasm_direct_example_base::build;

        build(cargo, target, RUNNER_MANIFEST, &["--bin", RUNNER_BINARY])?;
        build(
            cargo,
            target,
            MANIFEST,
            &["--bin", FOLDPIPE_BINARY, "--bin", FOLDWINDOW_BINARY],
        )?;
        build(
            cargo,
            target,
            GUEST_MANIFEST,
            &["--no-default-features", "--target", GUEST_TARGET],
        )?;
        let release = target.join("release");
        let tools = Self {
            runner: release.join(RUNNER_BINARY),
            foldpipe: release.join(FOLDPIPE_BINARY),
            foldwindow: release.join(FOLDWINDOW_BINARY),
            wasm: target.join(GUEST_TARGET).join("release").join(GUEST_MODULE),
            aot: work.join(GUEST_AOT),
        };
        let status = Command::new(&tools.runner)
            .arg("compile-guest")
            .arg("--guest")
            .arg(&tools.wasm)
            .arg("--output")
            .arg(&tools.aot)
            .status()?;
        if status.success() {
            Ok(tools)
        } else {
            Err(io::Error::other(format!(
                "the guest compilation ended with {status}"
            )))
        }
    }
}

/// The geometry and the grant every arm of a trial shares.
#[derive(Clone, Debug, Args)]
pub struct Geometry {
    /// Bytes of the shared region of the ePipe arms; K, M, G and T suffixes
    /// count powers of 1024.
    #[arg(long, default_value = "16M", value_parser = bytes)]
    pub region_bytes: u64,
    /// Payload bytes of one chunk.
    #[arg(long, default_value = "64K", value_parser = bytes)]
    pub chunk_bytes: u64,
    /// Chunks in flight: the ring entries, the pool chunks, the window slots
    /// and the transport credits.
    #[arg(long, default_value_t = 16)]
    pub credits: u64,
    /// Bound of every peer wait inside an arm, in milliseconds.
    #[arg(long, default_value_t = 30_000)]
    pub peer_timeout_ms: u64,
    /// Numeric region capability the ePipe consumers take.
    #[arg(long, default_value_t = 23)]
    pub capability: u64,
}

/// How an arm run ends.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Status {
    /// Every peer exits with success.
    Completed,
    /// A peer fails to start or exits with a failure.
    Failed,
    /// The arm outlives its deadline.
    TimedOut,
}

impl Status {
    /// Answers the name the records spell.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::TimedOut => "timeout",
        }
    }
}

impl fmt::Display for Status {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str(self.as_str())
    }
}

/// How an arm run ends and how long it takes.
#[derive(Copy, Clone, Debug)]
pub struct Outcome {
    /// How the run ends.
    pub status: Status,
    /// Nanoseconds from the first spawn through the last peer exit.
    pub elapsed_ns: u64,
}

/// A command prefix per peer role, such as a resource or syscall tracer; an
/// empty prefix runs the peer bare.
pub type Wrap<'w> = &'w dyn Fn(&str) -> Vec<OsString>;

/// The prefix that runs every peer bare.
pub fn bare(_role: &str) -> Vec<OsString> {
    Vec::new()
}

/// One configured arm launcher: the tools, the geometry, the input stream,
/// the directory of the scratch files and the log every peer writes to.
pub struct Launcher<'a> {
    /// The executables and guest modules.
    pub tools: &'a Tools,
    /// The geometry and the grant.
    pub geometry: &'a Geometry,
    /// The input stream every producer reads.
    pub input: &'a Path,
    /// The directory of the scratch files.
    pub work: &'a Path,
    /// The bound of one arm run.
    pub deadline: Duration,
    /// The log every peer writes to.
    pub log: &'a File,
}

impl Launcher<'_> {
    /// Runs `arm` over the input stream with `fold`, every peer wrapped by
    /// `wrap`, and answers how it ends and its elapsed time.
    pub fn run(
        &self,
        arm: Arm,
        fold: Fold,
        run_tag: u64,
        wrap: Wrap<'_>,
    ) -> io::Result<Outcome> {
        match arm {
            Arm::Guest | Arm::Host => self.epipe(arm, fold, run_tag, wrap),
            Arm::Window => self.window(fold, run_tag, wrap),
            Arm::Pipe => self.pipe(fold, run_tag, wrap),
            Arm::Tcp => self.tcp(fold, run_tag, wrap),
        }
    }

    /// Answers the peer command of `role` for `base`, behind the prefix
    /// `wrap` names, in its own process group and writing to the log.
    pub fn peer(
        &self,
        role: &str,
        base: &Command,
        wrap: Wrap<'_>,
    ) -> io::Result<Command> {
        let prefix = wrap(role);
        let mut command = match prefix.split_first() {
            Some((program, arguments)) => {
                let mut command = Command::new(program);
                command.args(arguments).arg(base.get_program());
                command
            }
            None => Command::new(base.get_program()),
        };
        command
            .args(base.get_args())
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(self.log.try_clone()?)
            .stderr(self.log.try_clone()?);
        Ok(command)
    }

    /// Appends the shared-region geometry options to `command`.
    fn region_options(&self, command: &mut Command, region: &Path, fold: Fold) {
        let geometry = self.geometry;
        command
            .arg("--path")
            .arg(region)
            .arg("--size")
            .arg(geometry.region_bytes.to_string())
            .arg("--chunk-size")
            .arg(geometry.chunk_bytes.to_string())
            .arg("--ring-capacity")
            .arg(geometry.credits.to_string())
            .arg("--pool-min-chunks")
            .arg(geometry.credits.to_string())
            .arg("--timeout-ms")
            .arg(geometry.peer_timeout_ms.to_string())
            .arg("--fold")
            .arg(fold.as_str());
    }

    /// Appends the copy-transport options to `command`.
    fn transport_options(&self, command: &mut Command, fold: Fold, tag: u64) {
        command
            .arg("--fold")
            .arg(fold.as_str())
            .arg("--chunk-size")
            .arg(self.geometry.chunk_bytes.to_string())
            .arg("--credit-chunks")
            .arg(self.geometry.credits.to_string())
            .arg("--run-tag")
            .arg(tag.to_string());
    }

    /// Answers the scratch path `name` takes for the run `run_tag`.
    fn scratch(&self, name: &str, run_tag: u64) -> PathBuf {
        self.work.join(format!("{name}-{run_tag:016x}"))
    }

    /// Runs the producer into a fresh shared region against the guest or
    /// the host consumer.
    fn epipe(
        &self,
        arm: Arm,
        fold: Fold,
        run_tag: u64,
        wrap: Wrap<'_>,
    ) -> io::Result<Outcome> {
        let region = self.scratch("region", run_tag);
        File::create_new(&region)?.set_len(self.geometry.region_bytes)?;
        let mut producer = Command::new(&self.tools.runner);
        producer.arg("produce").arg("--input").arg(self.input);
        self.region_options(&mut producer, &region, fold);
        let mut consumer = Command::new(&self.tools.runner);
        consumer.arg(match arm {
            Arm::Guest => "guest-consume",
            _ => "host-consume",
        });
        self.region_options(&mut consumer, &region, fold);
        consumer
            .arg("--capability")
            .arg(self.geometry.capability.to_string());
        if arm == Arm::Guest {
            consumer
                .arg("--guest")
                .arg(&self.tools.wasm)
                .arg("--guest-aot")
                .arg(&self.tools.aot);
        }
        let peers = vec![
            self.peer("producer", &producer, wrap)?,
            self.peer("consumer", &consumer, wrap)?,
        ];
        let outcome = self.launch(peers);
        fs::remove_file(&region)?;
        outcome
    }

    /// Runs the staging-window tool over the input stream.
    fn window(
        &self,
        fold: Fold,
        run_tag: u64,
        wrap: Wrap<'_>,
    ) -> io::Result<Outcome> {
        let mut base = Command::new(&self.tools.foldwindow);
        base.arg("--fold")
            .arg(fold.as_str())
            .arg("--chunk-size")
            .arg(self.geometry.chunk_bytes.to_string())
            .arg("--window-slots")
            .arg(self.geometry.credits.to_string())
            .arg("--run-tag")
            .arg(run_tag.to_string());
        let mut peer = self.peer("window", &base, wrap)?;
        peer.stdin(File::open(self.input)?);
        self.launch(vec![peer])
    }

    /// Runs the stamping producer against the consumer across a FIFO pair:
    /// the data FIFO and the credit acknowledgement FIFO.
    fn pipe(
        &self,
        fold: Fold,
        run_tag: u64,
        wrap: Wrap<'_>,
    ) -> io::Result<Outcome> {
        let data = self.scratch("data", run_tag);
        let ack = self.scratch("ack", run_tag);
        make_fifo(&data)?;
        make_fifo(&ack)?;
        let holder = File::options().read(true).write(true).open(&data)?;
        let mut consumer = Command::new(&self.tools.foldpipe);
        consumer.arg("consume");
        self.transport_options(&mut consumer, fold, run_tag);
        consumer.arg("--ack-write").arg(&ack);
        let mut producer = Command::new(&self.tools.foldpipe);
        producer.arg("stamp");
        self.transport_options(&mut producer, fold, run_tag);
        producer
            .arg("--ack-read")
            .arg(&ack)
            .arg("--output")
            .arg(&data);
        let mut consumer = self.peer("consumer", &consumer, wrap)?;
        consumer.stdin(holder.try_clone()?);
        let mut producer = self.peer("producer", &producer, wrap)?;
        producer.stdin(File::open(self.input)?);
        let outcome = self.launch(vec![consumer, producer]);
        drop(holder);
        fs::remove_file(&data)?;
        fs::remove_file(&ack)?;
        outcome
    }

    /// Runs the stamping producer against the consumer across a loopback
    /// TCP connection; the consumer adopts a listener bound before timing.
    fn tcp(
        &self,
        fold: Fold,
        run_tag: u64,
        wrap: Wrap<'_>,
    ) -> io::Result<Outcome> {
        let listener =
            TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))?;
        let address = listener.local_addr()?.to_string();
        let descriptor = listener.as_raw_fd();
        let mut consumer = Command::new(&self.tools.foldpipe);
        consumer.arg("consume");
        self.transport_options(&mut consumer, fold, run_tag);
        consumer.arg("--listen-fd").arg(descriptor.to_string());
        let mut producer = Command::new(&self.tools.foldpipe);
        producer.arg("stamp");
        self.transport_options(&mut producer, fold, run_tag);
        producer.arg("--connect").arg(&address);
        let mut consumer = self.peer("consumer", &consumer, wrap)?;
        // SAFETY: the hook runs between fork and exec and calls the
        // async-signal-safe `fcntl` alone.
        unsafe {
            consumer.pre_exec(move || inherit(descriptor));
        }
        let mut producer = self.peer("producer", &producer, wrap)?;
        producer.stdin(File::open(self.input)?);
        let outcome = self.launch(vec![consumer, producer]);
        drop(listener);
        outcome
    }

    /// Spawns every peer in order, waits for all of them within the
    /// deadline, and answers how the run ends and its elapsed time. A failed
    /// or late run ends every remaining peer group.
    pub fn launch(&self, peers: Vec<Command>) -> io::Result<Outcome> {
        let mut log = self.log;
        let timer = TrialTimer::start()?;
        let started = Instant::now();
        let mut status = Status::Completed;
        let mut children = Vec::with_capacity(peers.len());
        for mut peer in peers {
            match peer.spawn() {
                Ok(child) => children.push(child),
                Err(error) => {
                    writeln!(log, "spawn {:?}: {error}", peer.get_program())?;
                    status = Status::Failed;
                    break;
                }
            }
        }
        while !children.is_empty() {
            children.retain_mut(|child| match child.try_wait() {
                Ok(Some(exit)) => {
                    if !exit.success() {
                        status = Status::Failed;
                    }
                    false
                }
                Ok(None) => true,
                Err(_) => {
                    status = Status::Failed;
                    false
                }
            });
            if children.is_empty() {
                break;
            }
            if status == Status::Failed || started.elapsed() >= self.deadline {
                if status == Status::Completed {
                    status = Status::TimedOut;
                }
                for child in &mut children {
                    end_group(child);
                    child.wait()?;
                }
                break;
            }
            thread::sleep(POLL_INTERVAL);
        }
        let timing = timer.stop()?;
        Ok(Outcome {
            status,
            elapsed_ns: timing.elapsed_ns,
        })
    }
}

/// Sends `SIGKILL` to the process group `child` leads.
fn end_group(child: &Child) {
    if let Ok(group) = i32::try_from(child.id()) {
        // SAFETY: `kill` takes plain integers; a vanished group answers
        // `ESRCH`.
        unsafe {
            ::libc::kill(-group, consts::SIGKILL);
        }
    }
}

/// Clears close-on-exec on `descriptor`, so the next exec inherits it.
fn inherit(descriptor: RawFd) -> io::Result<()> {
    // SAFETY: `fcntl` takes plain integers and reports a bad descriptor.
    if unsafe { ::libc::fcntl(descriptor, consts::F_SETFD, 0) } == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Creates the FIFO `path` names, readable and writable by its owner.
fn make_fifo(path: &Path) -> io::Result<()> {
    let path =
        CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)?;
    // SAFETY: `path` is a NUL-terminated string that outlives the call.
    if unsafe { ::libc::mkfifo(path.as_ptr(), 0o600) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Answers the byte count `text` spells: plain bytes, or a `K`, `M`, `G` or
/// `T` suffix with an optional `iB`, each a power of 1024.
pub fn bytes(text: &str) -> Result<u64, String> {
    let digits = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(digits);
    let shift = match unit.strip_suffix("iB").unwrap_or(unit) {
        "" => 0,
        "K" => 10,
        "M" => 20,
        "G" => 30,
        "T" => 40,
        _ => return Err(format!("{text:?} carries an unknown byte unit")),
    };
    number
        .parse::<u64>()
        .ok()
        .and_then(|number| number.checked_mul(1 << shift))
        .ok_or_else(|| format!("{text:?} takes digits within u64"))
}

/// The SplitMix64 generator every seeded choice of a campaign draws from.
#[derive(Clone, Debug)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    /// Starts the generator at `seed`.
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Answers the next 64 pseudo-random bits.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(SPLITMIX_INCREMENT);
        let mut value = self.state;
        value = (value ^ (value >> 30)).wrapping_mul(SPLITMIX_MIX_FIRST);
        value = (value ^ (value >> 27)).wrapping_mul(SPLITMIX_MIX_SECOND);
        value ^ (value >> 31)
    }

    /// Answers a uniform index below the positive bound `upper`.
    pub fn index(&mut self, upper: usize) -> usize {
        let upper = upper.to_u64();
        let zone = u64::MAX - u64::MAX % upper;
        loop {
            let value = self.next_u64();
            if value < zone {
                return (value % upper).to_usize();
            }
        }
    }

    /// Shuffles `values` uniformly (Fisher-Yates).
    pub fn shuffle<T>(&mut self, values: &mut [T]) {
        for index in (1..values.len()).rev() {
            let other = self.index(index + 1);
            values.swap(index, other);
        }
    }
}

/// Writes `bytes` seeded pseudo-random bytes to a fresh file at `path`.
pub fn generate_input(path: &Path, bytes: u64, seed: u64) -> io::Result<()> {
    let mut output = BufWriter::new(File::create(path)?);
    let mut rng = SplitMix64::new(seed);
    let mut block = vec![0; READ_BYTES];
    let mut remaining = bytes;
    while remaining > 0 {
        let count = remaining.min(READ_BYTES.to_u64()).to_usize();
        for word in block[..count].chunks_mut(8) {
            let value = rng.next_u64().to_le_bytes();
            word.copy_from_slice(&value[..word.len()]);
        }
        output.write_all(&block[..count])?;
        remaining -= count.to_u64();
    }
    output
        .into_inner()
        .map_err(io::IntoInnerError::into_error)?
        .sync_all()
}

/// One scheduled arm run.
#[derive(Copy, Clone, Debug)]
pub struct Slot {
    /// The block the run belongs to.
    pub block: usize,
    /// The payload fold.
    pub fold: Fold,
    /// The rotation inside the block and fold.
    pub rotation: usize,
    /// The position inside the rotation.
    pub position: usize,
    /// The arm.
    pub arm: Arm,
    /// Whether the run warms the arm up and stays out of the summaries.
    pub warmup: bool,
    /// The nonzero tag the run carries.
    pub run_tag: u64,
}

/// Answers the seeded schedule: every block runs every fold, in a shuffled
/// order, through `warmups` warmup rotations and `rotations` measured
/// rotations, each rotation a shuffled order of `arms`.
pub fn schedule(
    seed: u64,
    blocks: usize,
    folds: &[Fold],
    arms: &[Arm],
    warmups: usize,
    rotations: usize,
) -> Vec<Slot> {
    let mut rng = SplitMix64::new(seed);
    let mut slots = Vec::new();
    for block in 0..blocks {
        let mut fold_order = folds.to_vec();
        rng.shuffle(&mut fold_order);
        for fold in fold_order {
            for rotation in 0..warmups + rotations {
                let mut arm_order = arms.to_vec();
                rng.shuffle(&mut arm_order);
                for (position, arm) in arm_order.into_iter().enumerate() {
                    slots.push(Slot {
                        block,
                        fold,
                        rotation,
                        position,
                        arm,
                        warmup: rotation < warmups,
                        run_tag: rng.next_u64() | 1,
                    });
                }
            }
        }
    }
    slots
}

/// One measured arm run of a campaign cell.
#[derive(Clone, Debug)]
pub struct Row {
    /// The cell the run belongs to, such as a stream size or a geometry.
    pub cell: String,
    /// The scheduled slot.
    pub slot: Slot,
    /// Bytes of the input stream.
    pub stream_bytes: u64,
    /// How the run ends and how long it takes.
    pub outcome: Outcome,
}

impl Row {
    /// Answers the seconds of a completed measured run.
    fn seconds(&self) -> Option<f64> {
        (!self.slot.warmup && self.outcome.status == Status::Completed)
            .then(|| self.outcome.elapsed_ns.to_f64_rounded() / 1e9)
    }
}

impl fmt::Display for Row {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            cell,
            slot,
            stream_bytes,
            outcome,
        } = self;
        write!(
            output,
            "{cell},{},{},{},{},{},{},{stream_bytes},{},{}",
            slot.block,
            slot.fold,
            slot.rotation,
            slot.position,
            slot.arm,
            slot.warmup,
            outcome.status,
            outcome.elapsed_ns,
        )
    }
}

/// Runs every slot of `slots` through `launcher` as the cell `cell`, appends
/// each row to `trials`, and answers the rows.
pub fn run_slots(
    launcher: &Launcher<'_>,
    cell: &str,
    stream_bytes: u64,
    slots: &[Slot],
    trials: &mut impl Write,
) -> io::Result<Vec<Row>> {
    let mut rows = Vec::with_capacity(slots.len());
    for slot in slots {
        let outcome = launcher.run(slot.arm, slot.fold, slot.run_tag, &bare)?;
        let row = Row {
            cell: cell.to_owned(),
            slot: *slot,
            stream_bytes,
            outcome,
        };
        writeln!(trials, "{row}")?;
        trials.flush()?;
        ::wasm_direct_core::tracing::info!(
            "{cell} block {} {} {}: {} in {} ns",
            slot.block,
            slot.fold,
            slot.arm,
            outcome.status,
            outcome.elapsed_ns,
        );
        rows.push(row);
    }
    Ok(rows)
}

/// Writes the summary of `rows` to `path`: per cell, fold and arm, the
/// measured and the completed runs, the mean and the median seconds, and the
/// geometric mean across blocks of guest time over arm time with its 95 %
/// Student-t interval.
pub fn write_summary(path: &Path, rows: &[Row]) -> io::Result<()> {
    let mut groups: BTreeMap<(&str, Fold, Arm), Vec<&Row>> = BTreeMap::new();
    for row in rows.iter().filter(|row| !row.slot.warmup) {
        groups
            .entry((&row.cell, row.slot.fold, row.slot.arm))
            .or_default()
            .push(row);
    }
    let mut output = BufWriter::new(File::create(path)?);
    writeln!(output, "{SUMMARY_HEADER}")?;
    for ((cell, fold, arm), group) in groups {
        let seconds: Vec<_> =
            group.iter().filter_map(|row| row.seconds()).collect();
        let [ratio, low, high] = guest_ratio(rows, cell, fold, arm)
            .map_or([String::new(), String::new(), String::new()], |values| {
                values.map(|value| format!("{value:.6}"))
            });
        writeln!(
            output,
            "{cell},{fold},{arm},{},{},{},{},{ratio},{low},{high}",
            group.len(),
            seconds.len(),
            decimal(mean(&seconds)),
            decimal(median(&seconds)),
        )?;
    }
    output.flush()
}

/// Answers `value` with nine decimals, and an empty field for a missing one.
pub fn decimal(value: Option<f64>) -> String {
    value.map_or_else(String::new, |value| format!("{value:.9}"))
}

/// Answers the mean seconds of the completed measured runs of `arm` per
/// block.
fn block_means(
    rows: &[Row],
    cell: &str,
    fold: Fold,
    arm: Arm,
) -> BTreeMap<usize, f64> {
    let mut blocks: BTreeMap<usize, Vec<f64>> = BTreeMap::new();
    for row in rows.iter().filter(|row| {
        row.cell == cell && row.slot.fold == fold && row.slot.arm == arm
    }) {
        if let Some(seconds) = row.seconds() {
            blocks.entry(row.slot.block).or_default().push(seconds);
        }
    }
    blocks
        .into_iter()
        .filter_map(|(block, seconds)| Some((block, mean(&seconds)?)))
        .collect()
}

/// Answers the geometric mean across blocks of guest time over `arm` time,
/// with the bounds of its 95 % Student-t interval.
fn guest_ratio(
    rows: &[Row],
    cell: &str,
    fold: Fold,
    arm: Arm,
) -> Option<[f64; 3]> {
    let guest = block_means(rows, cell, fold, Arm::Guest);
    let other = block_means(rows, cell, fold, arm);
    let logs: Vec<_> = guest
        .iter()
        .filter_map(|(block, guest)| Some((guest / other.get(block)?).ln()))
        .collect();
    let center = mean(&logs)?;
    let spread = match stdev(&logs) {
        Some(stdev) => {
            t_quantile(CONFIDENCE, logs.len() - 1) * stdev
                / logs.len().to_f64_rounded().sqrt()
        }
        None => 0.0,
    };
    Some([
        center.exp(),
        (center - spread).exp(),
        (center + spread).exp(),
    ])
}

/// Answers the mean of `values`, present for a nonempty slice.
pub fn mean(values: &[f64]) -> Option<f64> {
    (!values.is_empty())
        .then(|| values.iter().sum::<f64>() / values.len().to_f64_rounded())
}

/// Answers the median of `values`, present for a nonempty slice.
pub fn median(values: &[f64]) -> Option<f64> {
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let middle = sorted.len() / 2;
    match sorted.len() {
        0 => None,
        count if count % 2 == 1 => Some(sorted[middle]),
        _ => Some((sorted[middle - 1] + sorted[middle]) / 2.0),
    }
}

/// Answers the sample standard deviation of `values`, present for two
/// values and more.
pub fn stdev(values: &[f64]) -> Option<f64> {
    let center = mean(values)?;
    (values.len() > 1).then(|| {
        (values
            .iter()
            .map(|value| (value - center).powi(2))
            .sum::<f64>()
            / (values.len() - 1).to_f64_rounded())
        .sqrt()
    })
}

/// Answers the least-squares slope of `y` over `x` across `points`, present
/// for two distinct `x` values and more.
pub fn slope(points: &[(f64, f64)]) -> Option<f64> {
    let xs: Vec<_> = points.iter().map(|&(x, _)| x).collect();
    let ys: Vec<_> = points.iter().map(|&(_, y)| y).collect();
    let (x_mean, y_mean) = (mean(&xs)?, mean(&ys)?);
    let spread: f64 = xs.iter().map(|x| (x - x_mean).powi(2)).sum();
    let covariance: f64 = points
        .iter()
        .map(|&(x, y)| (x - x_mean) * (y - y_mean))
        .sum();
    (spread > 0.0).then(|| covariance / spread)
}

/// Answers the Student-t quantile of `probability` in [0.5, 1) with
/// `degrees` positive degrees of freedom, by bisection on the distribution.
fn t_quantile(probability: f64, degrees: usize) -> f64 {
    let degrees = degrees.to_f64_rounded();
    let mut low = 0.0;
    let mut high = 1.0;
    while t_distribution(high, degrees) < probability {
        high *= 2.0;
    }
    for _ in 0..160 {
        let middle = (low + high) / 2.0;
        if t_distribution(middle, degrees) < probability {
            low = middle;
        } else {
            high = middle;
        }
    }
    (low + high) / 2.0
}

/// Answers the Student-t distribution function at `t`.
fn t_distribution(t: f64, degrees: f64) -> f64 {
    let x = degrees / (degrees + t * t);
    let tail = 0.5 * regularized_beta(x, degrees / 2.0, 0.5);
    if t > 0.0 { 1.0 - tail } else { tail }
}

/// Answers the regularized incomplete beta function `I_x(a, b)`.
fn regularized_beta(x: f64, a: f64, b: f64) -> f64 {
    if x <= 0.0 {
        return 0.0;
    }
    if x >= 1.0 {
        return 1.0;
    }
    let front = (log_gamma(a + b) - log_gamma(a) - log_gamma(b)
        + a * x.ln()
        + b * (-x).ln_1p())
    .exp();
    if x < (a + 1.0) / (a + b + 2.0) {
        front * beta_fraction(a, b, x) / a
    } else {
        1.0 - front * beta_fraction(b, a, 1.0 - x) / b
    }
}

/// Answers the continued fraction of the incomplete beta function (Lentz).
fn beta_fraction(a: f64, b: f64, x: f64) -> f64 {
    let floor = |value: f64| if value.abs() < 1e-300 { 1e-300 } else { value };
    let mut c = 1.0;
    let mut d = 1.0 / floor(1.0 - (a + b) * x / (a + 1.0));
    let mut h = d;
    for m in 1..=10_000 {
        let step = f64::from(m);
        let twice = f64::from(2 * m);
        let even = step * (b - step) * x / ((a - 1.0 + twice) * (a + twice));
        d = 1.0 / floor(1.0 + even * d);
        c = floor(1.0 + even / c);
        h *= d * c;
        let odd = -(a + step) * (a + b + step) * x
            / ((a + twice) * (a + 1.0 + twice));
        d = 1.0 / floor(1.0 + odd * d);
        c = floor(1.0 + odd / c);
        let delta = d * c;
        h *= delta;
        if (delta - 1.0).abs() < 3e-14 {
            break;
        }
    }
    h
}

/// Answers the natural log of the gamma function (Lanczos).
fn log_gamma(value: f64) -> f64 {
    use std::f64::consts::PI;

    if value < 0.5 {
        return PI.ln() - (PI * value).sin().ln() - log_gamma(1.0 - value);
    }
    let z = value - 1.0;
    let sum = LANCZOS_COEFFICIENTS[1..]
        .iter()
        .zip(1..)
        .fold(LANCZOS_COEFFICIENTS[0], |sum, (coefficient, index)| {
            sum + coefficient / (z + f64::from(index))
        });
    let t = z + 7.5;
    0.5 * (2.0 * PI).ln() + (z + 0.5) * t.ln() - t + sum.ln()
}

/// Answers `text` as one quoted CSV field.
pub fn quoted(text: &str) -> String {
    format!("\"{}\"", text.replace('"', "\"\""))
}
