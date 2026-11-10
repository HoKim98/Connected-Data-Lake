use std::{
    collections::BTreeMap,
    env, fs,
    io::{self, Read, Write},
    net::TcpStream,
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::{ffi::OsStrExt, fs::OpenOptionsExt},
    },
    path::{Path, PathBuf},
    rc::Rc,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

use wasm_direct_service_device_smartssd::{
    kernel::attach,
    subring::{
        Activity, Arena, Client, Driver, Frame, Reply, Target,
        rdma::{Address, Queue},
    },
};

mod consts;
#[allow(dead_code, unexpected_cfgs)]
mod controller;
mod executor;
mod flow;
mod quiesce;
mod relations;
mod transition;
mod whole;

use self::flow::{CHUNK, Extent, LANES};

const REGION: usize = 64 << 20;
const NETWORK: u32 = 10_000;

fn owned_controller() -> io::Result<Option<executor::Executor<96>>> {
    let native = env::var("SIGBPF_OWNED_NATIVE")
        .is_ok_and(|mode| mode == consts::ENABLED);
    let program = env::var_os("SIGBPF_OWNED_CONTROLLER");
    let storage = env::var_os("SIGBPF_OWNED_STORAGE");
    if program.is_none() && storage.is_none() && !native {
        return Ok(None);
    }
    static IMAGE: OnceLock<Result<Arc<executor::Executable>, String>> =
        OnceLock::new();
    let image = IMAGE.get_or_init(|| {
        (|| -> io::Result<_> {
            if native {
                return Ok(executor::Executable::native::<96>(
                    |input, output| {
                        output.copy_from_slice(&controller::Controller::step(
                            input.try_into().unwrap(),
                        ));
                    },
                ));
            }
            if let Some(path) = storage {
                let offset = env::var("SIGBPF_OWNED_STORAGE_OFFSET")
                    .map_err(io::Error::other)?
                    .parse::<u64>()
                    .map_err(io::Error::other)?;
                let count = env::var("SIGBPF_OWNED_STORAGE_COUNT")
                    .map_err(io::Error::other)?
                    .parse::<u32>()
                    .map_err(io::Error::other)?;
                // The supervisor retains admitted storage workers and their
                // fixed shared RAM allocation through every child and endpoint
                // session.
                return unsafe {
                    executor::Executable::storage::<96>(
                        Path::new(&path),
                        offset,
                        count,
                        56,
                    )
                };
            }
            let program = program.ok_or(io::ErrorKind::InvalidInput)?;
            let relation = env::var_os("SIGBPF_OWNED_RELATION")
                .ok_or(io::ErrorKind::InvalidInput)?;
            if let Some(link) = env::var_os("SIGBPF_OWNED_LINK_FD") {
                use std::os::fd::{AsFd, FromRawFd, OwnedFd};
                let raw = link
                    .to_str()
                    .ok_or(io::ErrorKind::InvalidInput)?
                    .parse::<i32>()
                    .map_err(io::Error::other)?;
                // Atomic duplication retains the launcher's live registration.
                let raw =
                    unsafe { libc::fcntl(raw, consts::F_DUPFD_CLOEXEC, 0) };
                if raw < 0 {
                    return Err(io::Error::last_os_error());
                }
                let retained = unsafe { OwnedFd::from_raw_fd(raw) };
                return executor::Executable::retain::<96>(retained.as_fd());
            }
            if let Some(channel) = env::var_os("SIGBPF_OWNED_CHANNEL") {
                let channel = channel
                    .to_str()
                    .ok_or(io::ErrorKind::InvalidInput)?
                    .parse::<u32>()
                    .map_err(io::Error::other)?;
                let ordering = env::var("SIGBPF_OWNED_ORDER")
                    .map_err(io::Error::other)?
                    .split(',')
                    .map(str::parse::<u16>)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(io::Error::other)?;
                return executor::Executable::kernel::<96>(
                    &fs::read(program)?,
                    &fs::read(relation)?,
                    &ordering,
                    channel,
                );
            }
            executor::Executable::load::<96>(fs::read(program)?)
        })()
        .map_err(|error| error.to_string())
    });
    executor::Executor::open(
        image
            .as_ref()
            .map_err(|error| io::Error::other(error.clone()))?
            .clone(),
    )
    .map(Some)
}

#[repr(C)]
pub struct FileSpec {
    pub path: *const u8,
    pub path_len: usize,
    pub bytes: u64,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SnapshotIdentity {
    pub region: u64,
    pub term: u64,
    pub index: u64,
    pub destination: u64,
}

impl SnapshotIdentity {
    fn input(self, state: u64) -> [u64; 5] {
        [state, self.region, self.term, self.index, self.destination]
    }
}

type Record = unsafe extern "C" fn(*mut libc::c_void, *const u8, usize) -> i32;

struct Region(*mut u8);
impl Drop for Region {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.0.cast(), REGION);
        }
    }
}

fn arena() -> io::Result<Arena> {
    let pointer = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            REGION,
            consts::PROT_READ | consts::PROT_WRITE,
            consts::MAP_SHARED | consts::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if pointer == consts::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    let owner = Rc::new(Region(pointer.cast()));
    unsafe {
        Arena::format_region(
            0x54494b56534e4150,
            owner.0.cast(),
            REGION,
            8192,
            16,
            owner.clone(),
        )
    }
    .map_err(|e| io::Error::other(format!("replica arena: {e:?}")))
}

fn native(
    [state, ready, bytes, expected, ticket]: [u64; 5],
    generation: u64,
) -> u64 {
    let args = [state, ready, bytes, expected, ticket];
    if generation >= 3 {
        quiesce::transition(args)
    } else if generation >= 2 {
        transition::transition::<4>(args)
    } else {
        transition::transition::<8>(args)
    }
}

struct Policy {
    image: Option<attach::Image>,
    channel: u32,
    generation: u64,
    runtime: Option<relations::Runtime>,
    predecessors: Vec<u64>,
    program_bytes: u64,
    summary: Option<Vec<MetadataRule>>,
}

#[derive(Clone, Copy)]
struct MetadataRule {
    region: u64,
    destination: u64,
    term: u64,
    index: u64,
}
impl MetadataRule {
    fn allows(self, identity: SnapshotIdentity) -> bool {
        self.region != identity.region
            || ((self.destination == 0
                || self.destination != identity.destination)
                && identity.term >= self.term
                && identity.index >= self.index)
    }

    fn covers(self, previous: Self) -> bool {
        previous.region == 0
            || (self.region == previous.region
                && (previous.destination == 0
                    || self.destination == previous.destination)
                && self.term >= previous.term
                && self.index >= previous.index)
    }
}

impl Policy {
    fn open(generation: u64) -> io::Result<Self> {
        let mode = if env::var("SIGBPF_TIKV_RUNTIME").as_deref()
            == Ok(consts::ENABLED)
        {
            "rdma-runtime".into()
        } else {
            env::var("SIGBPF_TIKV_MODE").unwrap_or_default()
        };
        if !matches!(mode.as_str(), "rdma-sigbpf" | "rdma-runtime") {
            return Ok(Self {
                image: None,
                channel: 0,
                generation,
                runtime: None,
                predecessors: Vec::new(),
                program_bytes: 0,
                summary: None,
            });
        }
        let directory = PathBuf::from(
            env::var_os("SIGBPF_TIKV_POLICY")
                .ok_or_else(|| io::Error::other("SIGBPF_TIKV_POLICY"))?,
        );
        let selected = directory.join(format!("generation-{generation}"));
        if process_scope() && generation > 3 && !selected.is_dir() {
            return Err(io::ErrorKind::NotFound.into());
        }
        let directory = if selected.is_dir() {
            selected
        } else if generation >= 3 {
            directory.join("quiescent")
        } else if generation >= 2 {
            directory.join("bounded")
        } else {
            directory
        };
        let device = attach::Device::open(Path::new("/dev/sigbpf"))?;
        let declarations = if metadata_scope() {
            fs::read(directory.join("declarations"))?
        } else if generation >= 3 {
            relations::quiescent()
        } else {
            relations::declarations(if generation >= 2 { 4 } else { 8 })
        };
        let runtime = (mode == "rdma-runtime")
            .then(|| relations::Runtime::new(&declarations));
        let mut scalar = [0u8; 176];
        scalar[172] = 1;
        let admission = if runtime.is_some() {
            &scalar[..]
        } else {
            &declarations
        };
        let program = fs::read(directory.join("program.bpf"))?;
        let summary = if Cutover::configured() == Cutover::Summary {
            let bound = fs::read(directory.join("summary.bound"))?;
            if bound.len() < 8 + program.len()
                || bound[..8] != (program.len() as u64).to_le_bytes()
                || bound[8..8 + program.len()] != program
                || (bound.len() - 8 - program.len()) % 32 != 0
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let rows = bound[8 + program.len()..]
                .chunks_exact(32)
                .map(|row| {
                    let word = |at| {
                        u64::from_le_bytes(row[at..at + 8].try_into().unwrap())
                    };
                    MetadataRule {
                        region: word(0),
                        destination: word(8),
                        term: word(16),
                        index: word(24),
                    }
                })
                .collect();
            Some(rows)
        } else {
            None
        };
        let mut seed = [0; 4];
        fs::File::open("/dev/urandom")?.read_exact(&mut seed)?;
        let start = u32::from_ne_bytes(seed) % 60_000 + 1024;
        let mut log = vec![0; 1 << 20];
        for attempt in 0..64 {
            let channel = (start + attempt) % 60_000 + 1024;
            match attach::attach_generated(
                &device, &program, channel, admission, &mut log,
            ) {
                Ok(image) => {
                    return Ok(Self {
                        image: Some(image),
                        channel,
                        generation,
                        runtime,
                        predecessors: Vec::new(),
                        program_bytes: program.len() as u64,
                        summary,
                    });
                }
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(consts::EEXIST | consts::EBUSY)
                    ) =>
                {
                    continue;
                }
                Err(e) => {
                    return Err(io::Error::other(format!(
                        "sigBPF admission: {e}: {}",
                        String::from_utf8_lossy(&log).trim_end_matches('\0')
                    )));
                }
            }
        }
        Err(io::ErrorKind::AddrInUse.into())
    }

    fn step(&self, args: [u64; 5]) -> io::Result<u64> {
        let output = self.image.as_ref().map_or_else(
            || Ok(native(args, self.generation)),
            |image| image.invoke(args),
        )?;
        self.returned(args, output)
    }

    fn steps(&self, rows: &mut [[u64; 6]]) -> io::Result<()> {
        if let Some(image) = &self.image {
            image.invoke_rows(rows)?;
        } else {
            for row in rows.iter_mut() {
                row[5] = native(row[..5].try_into().unwrap(), self.generation);
            }
        }
        for row in rows {
            self.returned(row[..5].try_into().unwrap(), row[5])?;
        }
        Ok(())
    }

    fn restricted_step(
        &self,
        previous: &[Arc<Self>],
        args: [u64; 5],
    ) -> io::Result<u64> {
        let current = self.image.as_ref().ok_or(io::ErrorKind::InvalidInput)?;
        if previous.iter().any(|p| p.image.is_none()) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let output = match current.invoke_restricted(
            previous.iter().map(|p| p.image.as_ref().unwrap()),
            args,
        ) {
            Ok(output) => output,
            Err(error) if error.raw_os_error() == Some(consts::EACCES) => {
                event(
                    "restriction_clamped",
                    self.generation,
                    self.channel,
                    args[0],
                )?;
                args[0]
            }
            Err(error) => return Err(error),
        };
        self.returned(args, output)
    }

    fn returned(&self, args: [u64; 5], output: u64) -> io::Result<u64> {
        if self
            .runtime
            .as_ref()
            .is_some_and(|rules| !rules.allows(args, output))
        {
            event("runtime_rejected", self.generation, self.channel, output)?;
            return Err(io::Error::from_raw_os_error(consts::EACCES));
        }
        if !metadata_scope()
            && args[0] & 7 == 1
            && args[1] & (15 << 8) == 0
            && output == args[0]
        {
            event("effect_held", self.generation, self.channel, args[2])?;
        }
        if !metadata_scope()
            && args[0] & 7 == 1
            && (1..8).contains(&((args[1] >> 8) & 15))
            && output == args[0]
        {
            event("resource_held", self.generation, self.channel, args[2])?;
        }
        Ok(output)
    }
}

fn policy(generation: u64) -> io::Result<Arc<Policy>> {
    static ACTIVE: OnceLock<Mutex<BTreeMap<u64, Arc<Policy>>>> =
        OnceLock::new();
    let mut active = ACTIVE
        .get_or_init(|| Mutex::new(BTreeMap::new()))
        .lock()
        .map_err(|_| io::Error::other("replica policy owner"))?;
    if let Some(image) = active.get(&generation) {
        return Ok(image.clone());
    }
    let begin = Instant::now();
    let cpu = thread_cpu_ns()?;
    let admission_owner = admission_owner()?;
    let mut image = Policy::open(generation)?;
    if env::var("SIGBPF_TIKV_CUTOVER").as_deref() == Ok(consts::ENABLED)
        && !process_scope()
    {
        for preceding in active
            .values()
            .filter(|value| value.generation < generation)
        {
            if let (Some(new), Some(old)) = (&image.image, &preceding.image) {
                let outcome = new.restricts(old)?;
                let status =
                    u32::from_ne_bytes(outcome[..4].try_into().unwrap());
                if status == 0 {
                    image.predecessors.push(preceding.generation);
                }
                event(
                    if status == 0 {
                        "restriction_admitted"
                    } else {
                        "restriction_refused"
                    },
                    generation,
                    image.channel,
                    preceding.generation,
                )?;
            }
        }
    }
    let image = Arc::new(image);
    active.retain(|_, value| {
        Arc::strong_count(value) > 1
            || value.generation >= generation.saturating_sub(1)
    });
    event(
        "retained_policy_images",
        generation,
        image.channel,
        active.len() as u64 + 1,
    )?;
    event(
        "retained_policy_bytes",
        generation,
        image.channel,
        active
            .values()
            .map(|image| image.program_bytes)
            .sum::<u64>()
            + image.program_bytes,
    )?;
    let elapsed_ns = begin.elapsed().as_nanos() as u64;
    let cpu_ns = thread_cpu_ns()?.saturating_sub(cpu);
    event(
        "admission_elapsed_ns",
        generation,
        image.channel,
        elapsed_ns,
    )?;
    event("admission_cpu_ns", generation, image.channel, cpu_ns)?;
    drop(admission_owner);
    active.insert(generation, image.clone());
    Ok(image)
}

fn thread_cpu_ns() -> io::Result<u64> {
    let mut clock = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe {
        libc::clock_gettime(consts::CLOCK_THREAD_CPUTIME_ID, &mut clock)
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(clock.tv_sec as u64 * 1_000_000_000 + clock.tv_nsec as u64)
}

fn event(
    kind: &str,
    generation: u64,
    channel: u32,
    amount: u64,
) -> io::Result<()> {
    if let Some(path) = env::var_os("SIGBPF_TIKV_EVENTS") {
        static OUTPUT: Mutex<()> = Mutex::new(());
        let _owner = OUTPUT
            .lock()
            .map_err(|_| io::Error::other("replica event owner"))?;
        let mut output = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        let mut clock = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if unsafe { libc::clock_gettime(consts::CLOCK_MONOTONIC, &mut clock) }
            != 0
        {
            return Err(io::Error::last_os_error());
        }
        let monotonic_ns =
            clock.tv_sec as u64 * 1_000_000_000 + clock.tv_nsec as u64;
        let row = format!(
            "{{\"kind\":\"{kind}\",\"pid\":{},\"generation\":{generation},\"channel\":{channel},\"amount\":{amount},\"monotonic_ns\":{monotonic_ns}}}\n",
            std::process::id()
        );
        output.write_all(row.as_bytes())?;
    }
    Ok(())
}

fn snapshot_event(
    kind: &str,
    identity: SnapshotIdentity,
    generation: u64,
    sending: bool,
    effects: [u64; 2],
) -> io::Result<()> {
    if let Some(path) = env::var_os("SIGBPF_TIKV_EVENTS") {
        let mut output = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        let mut clock = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if unsafe { libc::clock_gettime(consts::CLOCK_MONOTONIC, &mut clock) }
            != 0
        {
            return Err(io::Error::last_os_error());
        }
        let ns = clock.tv_sec as u64 * 1_000_000_000 + clock.tv_nsec as u64;
        writeln!(
            output,
            "{{\"kind\":\"{kind}\",\"pid\":{},\"generation\":{generation},\"region\":{},\"term\":{},\"index\":{},\"destination\":{},\"sending\":{sending},\"send_bytes\":{},\"write_bytes\":{},\"monotonic_ns\":{ns}}}",
            std::process::id(),
            identity.region,
            identity.term,
            identity.index,
            identity.destination,
            effects[0],
            effects[1]
        )?;
    }
    Ok(())
}

fn limits() -> io::Result<(usize, u64)> {
    let Some(path) = env::var_os("SIGBPF_TIKV_CREDITS") else {
        return Ok((LANES, 1));
    };
    let text = fs::read_to_string(path)?;
    let mut words = text.split_whitespace();
    let credit: usize = words
        .next()
        .unwrap_or("")
        .parse()
        .map_err(io::Error::other)?;
    let generation: u64 = words
        .next()
        .unwrap_or("1")
        .parse()
        .map_err(io::Error::other)?;
    if credit > LANES || generation == 0 || generation > 0x7f_ffff {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok((credit, generation))
}

fn exchange(stream: &mut TcpStream, local: Address) -> io::Result<Address> {
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(&local.gid);
    bytes[16..20].copy_from_slice(&local.queue.to_le_bytes());
    bytes[20..24].copy_from_slice(&local.sequence.to_le_bytes());
    bytes[24..28].copy_from_slice(&local.mtu.to_le_bytes());
    bytes[28..30].copy_from_slice(&local.lid.to_le_bytes());
    stream.write_all(&bytes)?;
    stream.read_exact(&mut bytes)?;
    Ok(Address {
        gid: bytes[..16].try_into().unwrap(),
        queue: u32::from_le_bytes(bytes[16..20].try_into().unwrap()),
        sequence: u32::from_le_bytes(bytes[20..24].try_into().unwrap()),
        mtu: u32::from_le_bytes(bytes[24..28].try_into().unwrap()),
        lid: u16::from_le_bytes(bytes[28..30].try_into().unwrap()),
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cutover {
    Retained,
    Admitted,
    Direct,
    Runtime,
    Summary,
}

impl Cutover {
    fn configured() -> Self {
        match env::var("SIGBPF_TIKV_CUTOVER").as_deref() {
            Ok(consts::ENABLED) => Self::Admitted,
            Ok("direct") => Self::Direct,
            Ok("runtime") => Self::Runtime,
            Ok("summary") => Self::Summary,
            _ => Self::Retained,
        }
    }
}

struct ProcessPolicy {
    requested: u64,
    image: Arc<Policy>,
    preceding: Vec<Arc<Policy>>,
}

fn process_scope() -> bool {
    env::var("SIGBPF_TIKV_SCOPE").as_deref() == Ok("process")
}

fn metadata_scope() -> bool {
    env::var_os("SIGBPF_TIKV_METADATA").is_some()
}

fn transport_image() -> io::Result<Option<Arc<attach::Image>>> {
    if !metadata_scope() {
        return Ok(None);
    }
    static IMAGE: OnceLock<Mutex<Option<Arc<attach::Image>>>> = OnceLock::new();
    let mut retained = IMAGE
        .get_or_init(|| Mutex::new(None))
        .lock()
        .map_err(|_| io::Error::other("replica transport image"))?;
    if let Some(image) = retained.as_ref() {
        return Ok(Some(image.clone()));
    }
    let cpu = thread_cpu_ns()?;
    let admission = admission_owner()?;
    let root = env::var_os("SIGBPF_TIKV_POLICY")
        .ok_or_else(|| io::Error::other("SIGBPF_TIKV_POLICY"))?;
    let program = fs::read(Path::new(&root).join("transport/program.bpf"))?;
    let declarations = relations::quiescent();
    let device = attach::Device::open(Path::new("/dev/sigbpf"))?;
    let mut seed = [0; 4];
    fs::File::open("/dev/urandom")?.read_exact(&mut seed)?;
    let first = u32::from_ne_bytes(seed) % 60_000 + 1024;
    let mut log = vec![0; 1 << 20];
    for offset in 0..64 {
        let channel = (first + offset) % 60_000 + 1024;
        match attach::attach_generated(
            &device,
            &program,
            channel,
            &declarations,
            &mut log,
        ) {
            Ok(image) => {
                let image = Arc::new(image);
                *retained = Some(image.clone());
                event(
                    "transport_admission_cpu_ns",
                    3,
                    channel,
                    thread_cpu_ns()?.saturating_sub(cpu),
                )?;
                event(
                    "transport_image_bytes",
                    3,
                    channel,
                    program.len() as u64,
                )?;
                drop(admission);
                return Ok(Some(image));
            }
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(consts::EEXIST | consts::EBUSY)
                ) =>
            {
                ()
            }
            Err(error) => return Err(error),
        }
    }
    Err(io::ErrorKind::AddrInUse.into())
}

fn admission_owner() -> io::Result<Option<fs::File>> {
    if !process_scope() {
        return Ok(None);
    }
    let path = env::var_os("SIGBPF_TIKV_POLICY")
        .ok_or_else(|| io::Error::other("SIGBPF_TIKV_POLICY"))?;
    let owner = fs::File::open(path)?;
    if unsafe { libc::flock(owner.as_raw_fd(), consts::LOCK_EX) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Some(owner))
}

fn acquire(generation: u64) -> io::Result<(Arc<Policy>, Vec<Arc<Policy>>)> {
    if !process_scope() {
        return Ok((policy(generation)?, Vec::new()));
    }
    static SCOPE: OnceLock<Mutex<Option<ProcessPolicy>>> = OnceLock::new();
    let mut scope = SCOPE
        .get_or_init(|| Mutex::new(None))
        .lock()
        .map_err(|_| io::Error::other("replica restriction scope"))?;
    if let Some(current) = scope.as_ref() {
        if generation <= current.requested {
            return Ok((current.image.clone(), current.preceding.clone()));
        }
    }
    let first = match scope.as_ref() {
        Some(current) => current.requested + 1,
        None => env::var("SIGBPF_TIKV_SCOPE_BASE")
            .map_err(io::Error::other)?
            .parse::<u64>()
            .map_err(io::Error::other)?,
    };
    if first == 0 || generation < first {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    for revision in first..=generation {
        let image = policy(revision)?;
        let mut preceding = Vec::new();
        if let Some(current) = scope.as_mut() {
            match Cutover::configured() {
                Cutover::Admitted => {
                    let begin = Instant::now();
                    let cpu = thread_cpu_ns()?;
                    let admission_owner = admission_owner()?;
                    let new = image
                        .image
                        .as_ref()
                        .ok_or(io::ErrorKind::InvalidInput)?;
                    let old = current
                        .image
                        .image
                        .as_ref()
                        .ok_or(io::ErrorKind::InvalidInput)?;
                    let outcome = new.restricts(old)?;
                    let accepted =
                        u32::from_ne_bytes(outcome[..4].try_into().unwrap())
                            == 0;
                    let elapsed_ns = begin.elapsed().as_nanos() as u64;
                    let cpu_ns = thread_cpu_ns()?.saturating_sub(cpu);
                    drop(admission_owner);
                    event(
                        "restriction_elapsed_ns",
                        revision,
                        image.channel,
                        elapsed_ns,
                    )?;
                    event(
                        "restriction_cpu_ns",
                        revision,
                        image.channel,
                        cpu_ns,
                    )?;
                    event(
                        if accepted {
                            "restriction_admitted"
                        } else {
                            "restriction_refused"
                        },
                        revision,
                        image.channel,
                        current.image.generation,
                    )?;
                    if !accepted {
                        current.requested = revision;
                        event(
                            "scope_refused",
                            revision,
                            image.channel,
                            current.image.generation,
                        )?;
                        continue;
                    }
                }
                Cutover::Runtime => {
                    if current.preceding.len() >= 64 {
                        return Err(io::Error::from_raw_os_error(
                            consts::E2BIG,
                        ));
                    }
                    preceding = current.preceding.clone();
                    preceding.push(current.image.clone());
                }
                Cutover::Summary => {
                    let cpu = thread_cpu_ns()?;
                    let new = image
                        .summary
                        .as_ref()
                        .ok_or(io::ErrorKind::InvalidData)?;
                    let old = current
                        .image
                        .summary
                        .as_ref()
                        .ok_or(io::ErrorKind::InvalidData)?;
                    let accepted = old
                        .iter()
                        .all(|old| new.iter().any(|new| new.covers(*old)));
                    event(
                        "restriction_cpu_ns",
                        revision,
                        image.channel,
                        thread_cpu_ns()?.saturating_sub(cpu),
                    )?;
                    if !accepted {
                        current.requested = revision;
                        event(
                            "scope_refused",
                            revision,
                            image.channel,
                            current.image.generation,
                        )?;
                        continue;
                    }
                }
                _ => (),
            }
        }
        event(
            "scope_published",
            image.generation,
            image.channel,
            preceding.len() as u64,
        )?;
        *scope = Some(ProcessPolicy {
            requested: revision,
            image,
            preceding,
        });
    }
    let current = scope.as_ref().ok_or(io::ErrorKind::InvalidInput)?;
    Ok((current.image.clone(), current.preceding.clone()))
}

struct ActiveImage {
    controller: Option<executor::Executor<96>>,
    identity: u64,
    policy: std::cell::RefCell<Arc<Policy>>,
    preceding: std::cell::RefCell<Vec<Arc<Policy>>>,
    cutover: Cutover,
    profile: bool,
    elapsed: std::cell::Cell<u64>,
    cpu_elapsed: std::cell::Cell<u64>,
    batch_calls: std::cell::Cell<u64>,
    batch_rows: std::cell::Cell<u64>,
    transport: Option<Arc<attach::Image>>,
    snapshot: Option<SnapshotIdentity>,
    summary_cache: std::cell::Cell<Option<(u64, bool)>>,
    effects: Rc<[std::cell::Cell<u64>; 2]>,
    sending: bool,
}

impl ActiveImage {
    fn policy(&self) -> std::cell::Ref<'_, Arc<Policy>> {
        self.policy.borrow()
    }

    fn binding(&self) -> (u64, u32) {
        let image = self.policy();
        (image.generation, image.channel)
    }

    fn switch(
        &self,
        replacement: Arc<Policy>,
        inherited: Vec<Arc<Policy>>,
    ) -> io::Result<bool> {
        let mut image = self.policy.borrow_mut();
        if replacement.generation <= image.generation {
            return Ok(false);
        }
        match self.cutover {
            Cutover::Retained => return Ok(false),
            Cutover::Admitted
                if !process_scope()
                    && !replacement
                        .predecessors
                        .contains(&image.generation) =>
            {
                return Ok(false);
            }
            Cutover::Runtime if !process_scope() => {
                if self.preceding.borrow().len() == 64 {
                    return Ok(false);
                }
                self.preceding.borrow_mut().push(image.clone());
            }
            _ => (),
        }
        if process_scope() {
            *self.preceding.borrow_mut() = inherited;
        }
        let preceding = image.generation;
        *image = replacement;
        event("cutover", image.generation, image.channel, preceding)?;
        Ok(true)
    }
}

impl flow::Image for ActiveImage {
    fn generation(&self) -> u64 {
        self.identity
    }

    fn whole(&self) -> bool {
        self.controller.is_some()
    }

    fn chained(&self) -> bool {
        self.controller
            .as_ref()
            .is_some_and(|controller| controller.chained())
    }

    fn state(&self, input: [u64; 96]) -> Result<[u64; 96], i32> {
        self.controller
            .as_ref()
            .ok_or(consts::ENOTSUP)?
            .step(input)
            .map_err(|error| error.raw_os_error().unwrap_or(consts::EIO))
    }

    fn states(
        &self,
        words: &mut [[u64; 96]],
        carried: usize,
    ) -> Result<(), i32> {
        self.controller
            .as_ref()
            .ok_or(consts::ENOTSUP)?
            .chain(words, carried)
            .map_err(|error| error.raw_os_error().unwrap_or(consts::EIO))
    }

    fn steps(&self, rows: &mut [[u64; 6]]) -> Result<(), i32> {
        if self.transport.is_none()
            && self.snapshot.is_none()
            && !self.profile
            && self.preceding.borrow().is_empty()
        {
            let image = self.policy();
            image
                .steps(rows)
                .map_err(|error| error.raw_os_error().unwrap_or(consts::EIO))?;
            if image.image.is_some() && rows.len() > 1 {
                self.batch_calls.set(self.batch_calls.get() + 1);
                self.batch_rows
                    .set(self.batch_rows.get() + rows.len() as u64);
            }
            Ok(())
        } else {
            for row in rows {
                row[5] = self.step(row[..5].try_into().unwrap())?;
            }
            Ok(())
        }
    }

    fn step(&self, input: [u64; 5]) -> Result<u64, i32> {
        let cpu = self
            .profile
            .then(thread_cpu_ns)
            .transpose()
            .map_err(|e| e.raw_os_error().unwrap_or(consts::EIO))?;
        let sampled = self.profile.then(Instant::now);
        let result = (|| -> io::Result<u64> {
            let base = match self.transport.as_ref() {
                Some(image) => image.invoke(input)?,
                None => input[0],
            };
            if self.transport.is_some() && (base == input[0] || base >> 63 != 0)
            {
                return Ok(base);
            }
            let operand = self
                .snapshot
                .map_or(input, |snapshot| snapshot.input(input[0]));
            let previous = self.preceding.borrow();
            let image = self.policy();
            let output = if self.cutover == Cutover::Summary {
                let snapshot =
                    self.snapshot.ok_or(io::ErrorKind::InvalidInput)?;
                let allowed = match self.summary_cache.get() {
                    Some((generation, allowed))
                        if generation == image.generation =>
                    {
                        allowed
                    }
                    _ => {
                        let allowed = image
                            .summary
                            .as_ref()
                            .ok_or(io::ErrorKind::InvalidData)?
                            .iter()
                            .all(|rule| rule.allows(snapshot));
                        self.summary_cache
                            .set(Some((image.generation, allowed)));
                        allowed
                    }
                };
                if allowed { base } else { input[0] }
            } else if previous.is_empty() {
                image.step(operand)?
            } else {
                image.restricted_step(&previous, operand)?
            };
            if let Some(snapshot) = self.snapshot {
                if output == input[0] {
                    snapshot_event(
                        "metadata_denied",
                        snapshot,
                        image.generation,
                        self.sending,
                        [self.effects[0].get(), self.effects[1].get()],
                    )?;
                    event(
                        "metadata_denied_region",
                        image.generation,
                        image.channel,
                        snapshot.region,
                    )?;
                    event(
                        "metadata_denied_destination",
                        image.generation,
                        image.channel,
                        snapshot.destination,
                    )?;
                    event(
                        "metadata_denied_term",
                        image.generation,
                        image.channel,
                        snapshot.term,
                    )?;
                    event(
                        "metadata_denied_index",
                        image.generation,
                        image.channel,
                        snapshot.index,
                    )?;
                    return Err(io::Error::from_raw_os_error(consts::EACCES));
                }
                if output != base {
                    return Err(io::ErrorKind::InvalidData.into());
                }
            }
            Ok(output)
        })()
        .map_err(|e| e.raw_os_error().unwrap_or(consts::EIO));
        if let Some(sampled) = sampled {
            self.elapsed
                .set(self.elapsed.get() + sampled.elapsed().as_nanos() as u64);
        }
        if let Some(cpu) = cpu {
            let elapsed = thread_cpu_ns()
                .map_err(|e| e.raw_os_error().unwrap_or(consts::EIO))?
                .saturating_sub(cpu);
            self.cpu_elapsed.set(self.cpu_elapsed.get() + elapsed);
        }
        result
    }
}

impl Drop for ActiveImage {
    fn drop(&mut self) {
        if self.batch_calls.get() != 0 {
            let image = self.policy.borrow();
            if let Err(error) = event(
                "batch_calls",
                image.generation,
                image.channel,
                self.batch_calls.get(),
            ) {
                ::wasm_direct_core::tracing::warn!(
                    "failed to record an event: {error}"
                );
            }
            if let Err(error) = event(
                "batch_rows",
                image.generation,
                image.channel,
                self.batch_rows.get(),
            ) {
                ::wasm_direct_core::tracing::warn!(
                    "failed to record an event: {error}"
                );
            }
        }
        if self.profile {
            let image = self.policy.borrow();
            if let Err(error) = event(
                "execution_ns",
                image.generation,
                image.channel,
                self.elapsed.get(),
            ) {
                ::wasm_direct_core::tracing::warn!(
                    "failed to record an event: {error}"
                );
            }
            if let Err(error) = event(
                "execution_cpu_ns",
                image.generation,
                image.channel,
                self.cpu_elapsed.get(),
            ) {
                ::wasm_direct_core::tracing::warn!(
                    "failed to record an event: {error}"
                );
            }
        }
        if let Some(snapshot) = self.snapshot {
            if let Err(error) = snapshot_event(
                "snapshot_closed",
                snapshot,
                self.policy.borrow().generation,
                self.sending,
                [self.effects[0].get(), self.effects[1].get()],
            ) {
                ::wasm_direct_core::tracing::warn!(
                    "failed to record a snapshot event: {error}"
                );
            }
        }
    }
}

impl flow::Receipt for Reply {
    fn completion(&self) -> flow::Completion {
        flow::Completion {
            request: self.request,
            status: self.status,
            bytes: self.result,
            allocation: self.frame.index(),
            address: self.frame.payload().as_ptr() as usize,
        }
    }

    fn length(&self) -> usize {
        self.frame.payload().len()
    }

    fn word(&self, offset: usize) -> u64 {
        u64::from_le_bytes(
            self.frame.payload()[offset..offset + 8].try_into().unwrap(),
        )
    }

    fn put_word(&mut self, offset: usize, value: u64) {
        self.frame.payload_mut()[offset..offset + 8]
            .copy_from_slice(&value.to_le_bytes());
    }

    fn clear(&mut self, start: usize, end: usize) {
        self.frame.payload_mut()[start..end].fill(0);
    }
}

struct NativePort<'a> {
    client: &'a Client,
    record: Record,
    context: *mut libc::c_void,
    generation: u64,
    channel: u32,
    credit: usize,
    effects: &'a [std::cell::Cell<u64>; 2],
}

impl flow::Port<Reply> for NativePort<'_> {
    fn forward(
        &mut self,
        owner: Reply,
        command: [u32; 16],
        request: u64,
    ) -> Result<(), (i32, Reply)> {
        let result = self
            .client
            .forward(owner, &command, request)
            .map_err(|owner| (consts::ENOSPC, owner));
        if result.is_ok() && (request >> 3) & 7 == 3 {
            let counter = &self.effects[usize::from(command[1] < NETWORK)];
            counter.set(counter.get() + command[3] as u64);
        }
        if result.is_ok() && self.credit == 0 && (request >> 3) & 7 == 3 {
            if let Err(error) = event(
                if command[1] >= NETWORK {
                    "send_while_paused"
                } else {
                    "write_while_paused"
                },
                self.generation,
                self.channel,
                command[3] as u64,
            ) {
                ::wasm_direct_core::tracing::warn!(
                    "failed to record an event: {error}"
                );
            }
        }
        if result.is_ok()
            && (1..LANES).contains(&self.credit)
            && (request >> 3) & 7 == 3
        {
            if let Err(error) = event(
                if command[1] >= NETWORK {
                    "send_at_partial_credit"
                } else {
                    "write_at_partial_credit"
                },
                self.generation,
                self.channel,
                command[3] as u64,
            ) {
                ::wasm_direct_core::tracing::warn!(
                    "failed to record an event: {error}"
                );
            }
        }
        result
    }

    fn record(
        &mut self,
        owner: &Reply,
        offset: usize,
        bytes: usize,
    ) -> Result<(), i32> {
        let data = &owner.frame.payload()[offset..offset + bytes];
        let result =
            unsafe { (self.record)(self.context, data.as_ptr(), data.len()) };
        if result == 0 {
            Ok(())
        } else {
            Err(result.checked_abs().unwrap_or(consts::EIO))
        }
    }

    fn event(&mut self, kind: &'static str, amount: u64) -> Result<(), i32> {
        event(kind, self.generation, self.channel, amount)
            .map_err(|e| e.raw_os_error().unwrap_or(consts::EIO))
    }
}

fn flow_error((code, _owner): (i32, Reply)) -> io::Error {
    io::Error::from_raw_os_error(code)
}

struct Transfer {
    client: Client,
    driver: Driver,
    flow: flow::Flow<Reply, ActiveImage, Vec<Extent>>,
}

impl Transfer {
    fn start(
        &mut self,
        lane: usize,
        owner: Reply,
        record: Record,
        context: *mut libc::c_void,
    ) -> io::Result<()> {
        let (generation, channel) = self.flow.image().binding();
        let effects = self.flow.image().effects.clone();
        let mut port = NativePort {
            client: &self.client,
            record,
            context,
            generation,
            channel,
            credit: LANES,
            effects: &effects,
        };
        self.flow
            .start(lane, owner, &mut port)
            .map(|_| ())
            .map_err(flow_error)
    }

    fn complete(
        &mut self,
        owners: &mut Vec<Reply>,
        credit: usize,
        record: Record,
        context: *mut libc::c_void,
    ) -> io::Result<bool> {
        let (generation, channel) = self.flow.image().binding();
        let effects = self.flow.image().effects.clone();
        let mut port = NativePort {
            client: &self.client,
            record,
            context,
            generation,
            channel,
            credit,
            effects: &effects,
        };
        self.flow
            .complete_batch(owners, credit, &mut port)
            .map_err(flow_error)
    }

    fn resume(
        &mut self,
        credit: usize,
        record: Record,
        context: *mut libc::c_void,
    ) -> io::Result<bool> {
        let (generation, channel) = self.flow.image().binding();
        let effects = self.flow.image().effects.clone();
        let mut port = NativePort {
            client: &self.client,
            record,
            context,
            generation,
            channel,
            credit,
            effects: &effects,
        };
        self.flow.resume(credit, &mut port).map_err(flow_error)
    }
}

impl Drop for Transfer {
    fn drop(&mut self) {
        self.flow.cancel();
        for lane in 0..LANES {
            drop(self.flow.take_retained(lane));
        }
        // Completed held replies return here; Driver drop joins pending native
        // use.
    }
}

fn run(
    stream: &mut TcpStream,
    sending: bool,
    files: &[(PathBuf, u64)],
    record: Record,
    context: *mut libc::c_void,
    snapshot: Option<SnapshotIdentity>,
) -> io::Result<[u64; 24]> {
    if files.is_empty() || files.len() >= NETWORK as usize {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let started = Instant::now();
    if metadata_scope() != snapshot.is_some() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let (mut credit, mut generation) = limits()?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(Duration::from_secs(600)))?;
    stream.set_write_timeout(Some(Duration::from_secs(600)))?;
    let mut manifest = Vec::with_capacity(16 + files.len() * 8);
    manifest.extend_from_slice(&(files.len() as u64).to_le_bytes());
    manifest.extend_from_slice(&generation.to_le_bytes());
    for (_, bytes) in files {
        manifest.extend_from_slice(&bytes.to_le_bytes());
    }
    if let Some(snapshot) = snapshot {
        for word in [
            snapshot.region,
            snapshot.term,
            snapshot.index,
            snapshot.destination,
        ] {
            manifest.extend_from_slice(&word.to_le_bytes());
        }
    }
    stream.write_all(&manifest)?;
    let mut peer = vec![0; manifest.len()];
    stream.read_exact(&mut peer)?;
    if peer[..8] != manifest[..8] || peer[16..] != manifest[16..] {
        return Err(io::Error::other("replica file geometry"));
    }
    let selected = if sending {
        generation
    } else {
        u64::from_le_bytes(peer[8..16].try_into().unwrap())
    };
    if selected == 0 || selected > 0x7f_ffff {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let admission = Instant::now();
    let transport = transport_image()?;
    let (image, preceding) = acquire(if process_scope() {
        generation
    } else {
        selected
    })?;
    let controller = owned_controller()?;
    let admission_ns = admission.elapsed().as_nanos() as u64;

    let arena = arena()?;
    let ring = arena
        .reserve(1, 64)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let client = unsafe { Client::new(arena.clone(), ring.clone()) }
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut targets = Vec::new();
    let mut extents = Vec::new();
    let mut retained = Vec::new();
    for (index, (path, bytes)) in files.iter().enumerate() {
        if *bytes == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let file = fs::OpenOptions::new()
            .read(true)
            .write(!sending)
            .custom_flags(consts::O_DIRECT | consts::O_NOFOLLOW)
            .open(path)?;
        if sending && file.metadata()?.len() != *bytes {
            return Err(io::Error::other("replica source extent"));
        }
        if !sending {
            file.set_len(bytes.div_ceil(4096) * 4096)?;
        }
        retained.push(file.try_clone()?);
        targets.push((index as u32 + 1, Target::DirectFile(file)));
        for offset in (0..*bytes).step_by(CHUNK as usize) {
            let logical = (*bytes - offset).min(CHUNK) as u32;
            extents.push(Extent {
                file: index as u32 + 1,
                offset,
                logical,
                padded: logical.div_ceil(4096) * 4096,
            });
        }
    }
    if extents.len() >= u32::MAX as usize {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let device =
        env::var("SIGBPF_TIKV_RDMA").unwrap_or_else(|_| "bnxt_re0".into());
    let gid = env::var("SIGBPF_TIKV_GID")
        .unwrap_or_else(|_| "3".into())
        .parse()
        .map_err(io::Error::other)?;
    let active_lanes = LANES.min(extents.len());
    let mut queues = Vec::with_capacity(active_lanes);
    queues.push(Queue::open(arena.clone(), &device, 1, gid, 32)?);
    for _ in 1..active_lanes {
        queues.push(queues[0].sibling(32)?);
    }
    for (lane, mut queue) in queues.into_iter().enumerate() {
        let remote = exchange(stream, queue.address())?;
        queue.connect(remote)?;
        targets.push((NETWORK + lane as u32, Target::Rdma(queue)));
    }
    let mut driver =
        unsafe { Driver::with_targets(arena.clone(), ring, targets) }?;
    driver.pin_arena()?;
    let mut initial = Vec::new();
    for _ in 0..LANES.min(extents.len()) {
        initial.push(
            Frame::new(&arena, &[0; 16], CHUNK as usize + 4095)
                .map_err(|e| io::Error::other(format!("{e:?}")))?,
        );
    }
    let flow = flow::Flow::new(
        ActiveImage {
            controller,
            identity: selected,
            policy: std::cell::RefCell::new(image),
            preceding: std::cell::RefCell::new(preceding),
            cutover: Cutover::configured(),
            profile: env::var_os("SIGBPF_TIKV_PROFILE").is_some(),
            elapsed: std::cell::Cell::new(0),
            cpu_elapsed: std::cell::Cell::new(0),
            transport,
            snapshot,
            summary_cache: std::cell::Cell::new(None),
            batch_calls: std::cell::Cell::new(0),
            batch_rows: std::cell::Cell::new(0),
            effects: Rc::new([
                std::cell::Cell::new(0),
                std::cell::Cell::new(0),
            ]),
            sending,
        },
        extents,
        sending,
    )
    .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut transfer = Transfer {
        client,
        driver,
        flow,
    };
    for (lane, frame) in initial.into_iter().enumerate() {
        transfer.start(
            lane,
            Reply {
                request: 0,
                status: 0,
                result: 0,
                frame,
            },
            record,
            context,
        )?;
    }
    transfer.driver.progress(false)?;
    stream.write_all(&[1])?;
    let mut ready = [0];
    stream.read_exact(&mut ready)?;
    if ready != [1] {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let setup_ns = started.elapsed().as_nanos() as u64;
    if let Some(snapshot) = snapshot {
        snapshot_event(
            "snapshot_active",
            snapshot,
            transfer.flow.image().policy().generation,
            sending,
            [0, 0],
        )?;
    }
    event(
        "active",
        transfer.flow.image().policy().generation,
        transfer.flow.image().policy().channel,
        files.iter().map(|(_, length)| *length).sum(),
    )?;
    let mut refreshed = Instant::now() - Duration::from_millis(5);
    let mut catalog_changes = 0u64;
    let mut completed = Vec::with_capacity(LANES);
    while transfer.flow.completed() < transfer.flow.count() {
        let mut publication_calls = None;
        if started.elapsed() >= Duration::from_secs(600) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if refreshed.elapsed() >= Duration::from_millis(5) {
            let current = limits()?;
            if current.0 != credit {
                event(
                    "credits_seen",
                    transfer.flow.image().policy().generation,
                    transfer.flow.image().policy().channel,
                    current.0 as u64,
                )?;
            }
            credit = current.0;
            if current.1 != generation {
                let (_published, inherited) = acquire(current.1)?;
                event(
                    "published",
                    current.1,
                    _published.channel,
                    transfer.flow.image().policy().channel as u64,
                )?;
                publication_calls = Some(transfer.flow.words()[10]);
                if transfer.flow.image().switch(_published, inherited)?
                    && transfer.flow.image().cutover == Cutover::Direct
                {
                    transfer.flow.reconsider();
                }
                generation = current.1;
                catalog_changes += 1;
            }
            let mut closed = [0];
            stream.set_nonblocking(true)?;
            let disconnected = matches!(stream.peek(&mut closed), Ok(0));
            stream.set_nonblocking(false)?;
            if disconnected {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            refreshed = Instant::now();
        }
        transfer.driver.progress(false)?;
        let mut moved = false;
        while let Some(reply) = transfer
            .client
            .completion()
            .map_err(|e| io::Error::other(format!("{e:?}")))?
        {
            completed.push(reply);
        }
        if !completed.is_empty() {
            transfer.complete(&mut completed, credit, record, context)?;
            moved = true;
        }
        transfer.driver.progress(false)?;
        while let Some(reply) = transfer
            .client
            .completion()
            .map_err(|e| io::Error::other(format!("{e:?}")))?
        {
            completed.push(reply);
        }
        if completed.is_empty() {
            moved |= transfer.resume(credit, record, context)?;
        }
        if let Some(before) = publication_calls {
            event(
                "cutover_reconsidered",
                transfer.flow.image().policy().generation,
                transfer.flow.image().policy().channel,
                transfer.flow.words()[10] - before,
            )?;
        }
        if !moved && completed.is_empty() {
            transfer.driver.wait_ready(5)?;
        }
    }
    if !sending {
        for (file, (_, bytes)) in retained.iter().zip(files) {
            file.set_len(*bytes)?;
        }
    }
    let a: Activity = transfer.driver.activity();
    let mut result = transfer.flow.words();
    result[20] = catalog_changes;
    result[0] = started.elapsed().as_nanos() as u64;
    result[1] = files.iter().map(|(_, bytes)| *bytes).sum();
    result[2] = a.submitted;
    result[3] = a.completed;
    result[4] = a.fixed_buffer_submissions;
    result[5] = a.rdma_send_bytes;
    result[6] = a.rdma_receive_bytes;
    result[7] = a.rdma_completed;
    result[8] = transfer.flow.count() as u64;
    result[9] = a.peak as u64;
    result[13] = transfer.flow.image().policy().generation;
    result[14] = u64::from(transfer.flow.image().policy().channel);
    result[15] = u64::from(sending);
    result[16] = u64::from(transfer.flow.image().policy().image.is_some());
    result[17] = transfer.flow.completed() as u64;
    result[18] = transfer.flow.committed() as u64;
    result[19] = REGION as u64;
    result[21] = generation;
    result[22] = admission_ns;
    result[23] = setup_ns;
    if let Some(controller) = transfer.flow.image().controller.as_ref() {
        let (kind, amount) = controller.activity();
        event(kind, selected, 96, amount)?;
        if let Some(entries) = controller.kernel_entries() {
            event("owned_kernel_entries", selected, 96, entries)?;
        }
    }
    stream.write_all(&[2])?;
    stream.read_exact(&mut ready)?;
    if ready != [2] {
        return Err(io::ErrorKind::InvalidData.into());
    }
    event(
        "policy_limited",
        transfer.flow.image().policy().generation,
        transfer.flow.image().policy().channel,
        transfer.flow.limited(),
    )?;
    Ok(result)
}

/// The caller supplies an exclusive output region of `capacity` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sigbpf_replica_declarations(
    generation: u64,
    output: *mut u8,
    capacity: usize,
) -> usize {
    let bytes = if generation >= 3 {
        relations::quiescent()
    } else {
        relations::declarations(if generation >= 2 { 4 } else { 8 })
    };
    if !output.is_null() && capacity >= bytes.len() {
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len());
        }
    }
    bytes.len()
}

#[unsafe(no_mangle)]
pub extern "C" fn sigbpf_replica_initialize() -> i32 {
    match std::panic::catch_unwind(|| -> io::Result<()> {
        let (_, generation) = limits()?;
        transport_image()?;
        acquire(generation)?;
        owned_controller()?;
        static WATCHER: OnceLock<()> = OnceLock::new();
        WATCHER.get_or_init(|| {
            if let Some(path) = env::var_os("SIGBPF_TIKV_PREPARE") {
                std::thread::spawn(move || {
                    let mut prepared = generation;
                    loop {
                        if let Ok(requested) = fs::read_to_string(&path) {
                            if let Ok(requested) = requested.trim().parse::<u64>() {
                                if requested > prepared && requested <= 0x7f_ffff {
                                    match policy(requested) {
                                        Ok(image) => {
                                            if let Err(error) = event("prepared", requested, image.channel, 0) {
                                                ::wasm_direct_core::tracing::warn!("failed to record an event: {error}");
                                            }
                                            prepared = requested;
                                        }
                                        Err(error) => eprintln!("sigBPF replica preparation: {error}"),
                                    }
                                }
                            }
                        }
                        if process_scope() {
                            if let Ok((_, requested)) = limits() {
                                if let Err(error) = acquire(requested) {
                                    eprintln!("sigBPF replica scope: {error}");
                                }
                            }
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                });
            }
        });
        Ok(())
    }) {
        Ok(Ok(_)) => 0,
        Ok(Err(error)) => {
            eprintln!("sigBPF replica admission: {error}");
            error.raw_os_error().unwrap_or(consts::EIO)
        }
        Err(_) => consts::EFAULT,
    }
}

/// The caller retains the socket, file descriptions, callback context and
/// 24-word result allocation through this synchronous call. The callback
/// borrows the completed registered payload and returns an errno on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sigbpf_replica_transfer(
    fd: RawFd,
    sending: u32,
    specs: *const FileSpec,
    count: usize,
    record: Record,
    context: *mut libc::c_void,
    output: *mut u64,
) -> i32 {
    unsafe {
        transfer_entry(fd, sending, specs, count, record, context, output, None)
    }
}

/// The caller retains an immutable native snapshot identity for this
/// invocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sigbpf_replica_transfer_snapshot(
    fd: RawFd,
    sending: u32,
    specs: *const FileSpec,
    count: usize,
    record: Record,
    context: *mut libc::c_void,
    output: *mut u64,
    snapshot: *const SnapshotIdentity,
) -> i32 {
    if snapshot.is_null() {
        return consts::EINVAL;
    }
    let snapshot = unsafe { *snapshot };
    if snapshot.region == 0 || snapshot.destination == 0 {
        return consts::EINVAL;
    }
    unsafe {
        transfer_entry(
            fd,
            sending,
            specs,
            count,
            record,
            context,
            output,
            Some(snapshot),
        )
    }
}

unsafe fn transfer_entry(
    fd: RawFd,
    sending: u32,
    specs: *const FileSpec,
    count: usize,
    record: Record,
    context: *mut libc::c_void,
    output: *mut u64,
    snapshot: Option<SnapshotIdentity>,
) -> i32 {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
        || -> io::Result<()> {
            if specs.is_null()
                || output.is_null()
                || count == 0
                || count >= NETWORK as usize
                || sending > 1
            {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let specs = unsafe { std::slice::from_raw_parts(specs, count) };
            let mut files = Vec::with_capacity(count);
            for spec in specs {
                if spec.path.is_null()
                    || spec.path_len == 0
                    || spec.path_len > 4096
                {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                let bytes = unsafe {
                    std::slice::from_raw_parts(spec.path, spec.path_len)
                };
                files.push((
                    PathBuf::from(std::ffi::OsStr::from_bytes(bytes)),
                    spec.bytes,
                ));
            }
            let duplicate =
                unsafe { libc::fcntl(fd, consts::F_DUPFD_CLOEXEC, 0) };
            if duplicate < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut stream = unsafe { TcpStream::from_raw_fd(duplicate) };
            let result = run(
                &mut stream,
                sending == 1,
                &files,
                record,
                context,
                snapshot,
            )?;
            unsafe {
                std::ptr::copy_nonoverlapping(
                    result.as_ptr(),
                    output,
                    result.len(),
                );
            }
            Ok(())
        },
    ));
    match outcome {
        Ok(Ok(())) => 0,
        Ok(Err(error)) => {
            eprintln!("sigBPF replica: {error}");
            error.raw_os_error().unwrap_or(consts::EIO).abs()
        }
        Err(_) => consts::EFAULT,
    }
}
