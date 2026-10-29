use std::{
    collections::BTreeMap,
    env, fs,
    io::{self, Read, Write},
    net::TcpStream,
    os::fd::{FromRawFd, RawFd},
    os::unix::{ffi::OsStrExt, fs::OpenOptionsExt},
    path::{Path, PathBuf},
    rc::Rc,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};
use wasm_direct_service_device_smartssd::{
    kernel::attach,
    subring::{Activity, Arena, Client, Driver, Frame, Reply, Target, rdma::{Address, Queue}},
};
mod relations;
mod transition;
mod quiesce;
mod flow;
use flow::{Extent, LANES};
const CHUNK: u64 = 256 << 10;
const REGION: usize = 16 << 20;
const NETWORK: u32 = 10_000;

#[repr(C)]
pub struct FileSpec {
    pub path: *const u8,
    pub path_len: usize,
    pub bytes: u64,
}

type Record = unsafe extern "C" fn(*mut libc::c_void, *const u8, usize) -> i32;

struct Region(*mut u8);
impl Drop for Region {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.0.cast(), REGION); }
    }
}

fn arena() -> io::Result<Arena> {
    let pointer = unsafe {
        libc::mmap(std::ptr::null_mut(), REGION, libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS, -1, 0)
    };
    if pointer == libc::MAP_FAILED { return Err(io::Error::last_os_error()); }
    let owner = Rc::new(Region(pointer.cast()));
    unsafe { Arena::format_region(0x54494b56534e4150, owner.0.cast(), REGION, 2048, 16, owner.clone()) }
        .map_err(|e| io::Error::other(format!("replica arena: {e:?}")))
}

fn native([state, ready, bytes, expected, ticket]: [u64; 5], generation: u64) -> u64 {
    let args = [state, ready, bytes, expected, ticket];
    if generation >= 3 { quiesce::transition(args) }
    else if generation >= 2 { transition::transition::<4>(args) }
    else { transition::transition::<8>(args) }
}

struct Policy {
    image: Option<attach::Image>,
    channel: u32,
    generation: u64,
    runtime: Option<relations::Runtime>,
}

impl Policy {
    fn open(generation: u64) -> io::Result<Self> {
        let mode = if env::var("SIGBPF_TIKV_RUNTIME").as_deref() == Ok("1") { "rdma-runtime".into() }
            else { env::var("SIGBPF_TIKV_MODE").unwrap_or_default() };
        if !matches!(mode.as_str(), "rdma-sigbpf" | "rdma-runtime") {
            return Ok(Self { image: None, channel: 0, generation, runtime: None });
        }
        let directory = PathBuf::from(env::var_os("SIGBPF_TIKV_POLICY")
            .ok_or_else(|| io::Error::other("SIGBPF_TIKV_POLICY"))?);
        let directory = if generation >= 3 { directory.join("quiescent") }
            else if generation >= 2 { directory.join("bounded") } else { directory };
        let device = attach::Device::open(Path::new("/dev/sigbpf"))?;
        let declarations = if generation >= 3 { relations::quiescent() }
            else { relations::declarations(if generation >= 2 { 4 } else { 8 }) };
        let runtime = (mode == "rdma-runtime").then(|| relations::Runtime::new(&declarations));
        let mut scalar = [0u8; 176];
        scalar[172] = 1;
        let admission = if runtime.is_some() { &scalar[..] } else { &declarations };
        let program = fs::read(directory.join("program.bpf"))?;
        let mut seed = [0; 4];
        fs::File::open("/dev/urandom")?.read_exact(&mut seed)?;
        let start = u32::from_ne_bytes(seed) % 60_000 + 1024;
        let mut log = vec![0; 1 << 20];
        for attempt in 0..64 {
            let channel = (start + attempt) % 60_000 + 1024;
            match attach::attach_generated(&device, &program, channel, admission, &mut log) {
                Ok(image) => return Ok(Self { image: Some(image), channel, generation, runtime }),
                Err(e) if matches!(e.raw_os_error(), Some(libc::EEXIST | libc::EBUSY)) => continue,
                Err(e) => return Err(io::Error::other(format!("sigBPF admission: {e}: {}", String::from_utf8_lossy(&log).trim_end_matches('\0')))),
            }
        }
        Err(io::ErrorKind::AddrInUse.into())
    }

    fn step(&self, args: [u64; 5]) -> io::Result<u64> {
        let output = self.image.as_ref().map_or_else(|| Ok(native(args, self.generation)),
            |image| image.invoke(args))?;
        if self.runtime.as_ref().is_some_and(|rules| !rules.allows(args, output)) {
            event("runtime_rejected", self.generation, self.channel, output)?;
            return Err(io::Error::from_raw_os_error(libc::EACCES));
        }
        if args[0] & 7 == 1 && args[1] & (15 << 8) == 0 && output == args[0] {
            event("effect_held", self.generation, self.channel, args[2])?;
        }
        Ok(output)
    }
}

fn policy(generation: u64) -> io::Result<Arc<Policy>> {
    static ACTIVE: OnceLock<Mutex<BTreeMap<u64, Arc<Policy>>>> = OnceLock::new();
    let mut active = ACTIVE.get_or_init(|| Mutex::new(BTreeMap::new())).lock()
        .map_err(|_| io::Error::other("replica policy owner"))?;
    if let Some(image) = active.get(&generation) { return Ok(image.clone()); }
    let image = Arc::new(Policy::open(generation)?);
    active.retain(|_, value| Arc::strong_count(value) > 1
        || value.generation >= generation.saturating_sub(1));
    active.insert(generation, image.clone());
    Ok(image)
}

fn event(kind: &str, generation: u64, channel: u32, amount: u64) -> io::Result<()> {
    if let Some(path) = env::var_os("SIGBPF_TIKV_EVENTS") {
        static OUTPUT: Mutex<()> = Mutex::new(());
        let _owner = OUTPUT.lock().map_err(|_| io::Error::other("replica event owner"))?;
        let mut output = fs::OpenOptions::new().create(true).append(true).open(path)?;
        let mut clock = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let monotonic_ns = clock.tv_sec as u64 * 1_000_000_000 + clock.tv_nsec as u64;
        let row = format!("{{\"kind\":\"{kind}\",\"pid\":{},\"generation\":{generation},\"channel\":{channel},\"amount\":{amount},\"monotonic_ns\":{monotonic_ns}}}\n", std::process::id());
        output.write_all(row.as_bytes())?;
    }
    Ok(())
}

fn limits() -> io::Result<(usize, u64)> {
    let Some(path) = env::var_os("SIGBPF_TIKV_CREDITS") else { return Ok((LANES, 1)); };
    let text = fs::read_to_string(path)?;
    let mut words = text.split_whitespace();
    let credit: usize = words.next().unwrap_or("").parse().map_err(io::Error::other)?;
    let generation: u64 = words.next().unwrap_or("1").parse().map_err(io::Error::other)?;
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
    Ok(Address { gid: bytes[..16].try_into().unwrap(),
        queue: u32::from_le_bytes(bytes[16..20].try_into().unwrap()),
        sequence: u32::from_le_bytes(bytes[20..24].try_into().unwrap()),
        mtu: u32::from_le_bytes(bytes[24..28].try_into().unwrap()),
        lid: u16::from_le_bytes(bytes[28..30].try_into().unwrap()) })
}

struct ActiveImage {
    policy: Arc<Policy>,
    profile: bool,
    elapsed: std::cell::Cell<u64>,
}

impl flow::Image for ActiveImage {
    fn generation(&self) -> u64 { self.policy.generation }
    fn step(&self, input: [u64; 5]) -> Result<u64, i32> {
        let sampled = self.profile.then(Instant::now);
        let result = self.policy.step(input).map_err(|e| e.raw_os_error().unwrap_or(libc::EIO));
        if let Some(sampled) = sampled {
            self.elapsed.set(self.elapsed.get() + sampled.elapsed().as_nanos() as u64);
        }
        result
    }
}

impl flow::Receipt for Reply {
    fn completion(&self) -> flow::Completion {
        flow::Completion { request: self.request, status: self.status, bytes: self.result,
            allocation: self.frame.index(), address: self.frame.payload().as_ptr() as usize }
    }
    fn length(&self) -> usize { self.frame.payload().len() }
    fn word(&self, offset: usize) -> u64 {
        u64::from_le_bytes(self.frame.payload()[offset..offset + 8].try_into().unwrap())
    }
    fn put_word(&mut self, offset: usize, value: u64) {
        self.frame.payload_mut()[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    fn clear(&mut self, start: usize, end: usize) { self.frame.payload_mut()[start..end].fill(0); }
}

struct NativePort<'a> {
    client: &'a Client,
    record: Record,
    context: *mut libc::c_void,
    generation: u64,
    channel: u32,
    credit: usize,
}

impl flow::Port<Reply> for NativePort<'_> {
    fn forward(&mut self, owner: Reply, command: [u32; 16], request: u64)
        -> Result<(), (i32, Reply)> {
        let result = self.client.forward(owner, &command, request).map_err(|owner| (libc::ENOSPC, owner));
        if result.is_ok() && self.credit == 0 && (request >> 3) & 7 == 3 {
            let _ = event(if command[1] >= NETWORK { "send_while_paused" } else { "write_while_paused" },
                self.generation, self.channel, command[3] as u64);
        }
        result
    }
    fn record(&mut self, owner: &Reply, offset: usize, bytes: usize) -> Result<(), i32> {
        let data = &owner.frame.payload()[offset..offset + bytes];
        let result = unsafe { (self.record)(self.context, data.as_ptr(), data.len()) };
        if result == 0 { Ok(()) } else { Err(result.checked_abs().unwrap_or(libc::EIO)) }
    }
    fn event(&mut self, kind: &'static str, amount: u64) -> Result<(), i32> {
        event(kind, self.generation, self.channel, amount).map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))
    }
}

fn flow_error((code, _owner): (i32, Reply)) -> io::Error { io::Error::from_raw_os_error(code) }

struct Transfer {
    client: Client,
    driver: Driver,
    flow: flow::Flow<Reply, ActiveImage, Vec<Extent>>,
}

impl Transfer {
    fn start(&mut self, lane: usize, owner: Reply, record: Record, context: *mut libc::c_void)
        -> io::Result<()> {
        let image = &self.flow.image().policy;
        let mut port = NativePort { client: &self.client, record, context,
            generation: image.generation, channel: image.channel, credit: LANES };
        self.flow.start(lane, owner, &mut port).map(|_| ()).map_err(flow_error)
    }

    fn complete(&mut self, owner: Reply, credit: usize, record: Record, context: *mut libc::c_void)
        -> io::Result<bool> {
        let image = &self.flow.image().policy;
        let mut port = NativePort { client: &self.client, record, context,
            generation: image.generation, channel: image.channel, credit };
        self.flow.complete(owner, credit, &mut port).map_err(flow_error)
    }

    fn resume(&mut self, credit: usize, record: Record, context: *mut libc::c_void)
        -> io::Result<bool> {
        let image = &self.flow.image().policy;
        let mut port = NativePort { client: &self.client, record, context,
            generation: image.generation, channel: image.channel, credit };
        self.flow.resume(credit, &mut port).map_err(flow_error)
    }
}

impl Drop for Transfer {
    fn drop(&mut self) {
        self.flow.cancel();
        for lane in 0..LANES { drop(self.flow.take_retained(lane)); }
        // Completed held replies return here; Driver drop joins pending native use.
    }
}

fn run(stream: &mut TcpStream, sending: bool, files: &[(PathBuf, u64)],
    record: Record, context: *mut libc::c_void) -> io::Result<[u64; 24]> {
    if files.is_empty() || files.len() >= NETWORK as usize {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let started = Instant::now();
    let (mut credit, mut generation) = limits()?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(Duration::from_secs(600)))?;
    stream.set_write_timeout(Some(Duration::from_secs(600)))?;
    let mut manifest = Vec::with_capacity(16 + files.len() * 8);
    manifest.extend_from_slice(&(files.len() as u64).to_le_bytes());
    manifest.extend_from_slice(&generation.to_le_bytes());
    for (_, bytes) in files { manifest.extend_from_slice(&bytes.to_le_bytes()); }
    stream.write_all(&manifest)?;
    let mut peer = vec![0; manifest.len()];
    stream.read_exact(&mut peer)?;
    if peer[..8] != manifest[..8] || peer[16..] != manifest[16..] {
        return Err(io::Error::other("replica file geometry"));
    }
    let selected = if sending { generation }
        else { u64::from_le_bytes(peer[8..16].try_into().unwrap()) };
    if selected == 0 || selected > 0x7f_ffff {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let admission = Instant::now();
    let image = policy(selected)?;
    let admission_ns = admission.elapsed().as_nanos() as u64;

    let arena = arena()?;
    let ring = arena.reserve(1, 64).map_err(|e| io::Error::other(format!("{e:?}")))?;
    let client = unsafe { Client::new(arena.clone(), ring.clone()) }
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut targets = Vec::new();
    let mut extents = Vec::new();
    let mut retained = Vec::new();
    for (index, (path, bytes)) in files.iter().enumerate() {
        if *bytes == 0 { return Err(io::ErrorKind::InvalidInput.into()); }
        let file = fs::OpenOptions::new().read(true).write(!sending)
            .custom_flags(libc::O_DIRECT | libc::O_NOFOLLOW).open(path)?;
        if sending && file.metadata()?.len() != *bytes {
            return Err(io::Error::other("replica source extent"));
        }
        if !sending { file.set_len(bytes.div_ceil(4096) * 4096)?; }
        retained.push(file.try_clone()?);
        targets.push((index as u32 + 1, Target::DirectFile(file)));
        for offset in (0..*bytes).step_by(CHUNK as usize) {
            let logical = (*bytes - offset).min(CHUNK) as u32;
            extents.push(Extent { file: index as u32 + 1, offset, logical,
                padded: logical.div_ceil(4096) * 4096 });
        }
    }
    if extents.len() >= u32::MAX as usize { return Err(io::ErrorKind::InvalidInput.into()); }
    let device = env::var("SIGBPF_TIKV_RDMA").unwrap_or_else(|_| "bnxt_re0".into());
    let gid = env::var("SIGBPF_TIKV_GID").unwrap_or_else(|_| "3".into())
        .parse().map_err(io::Error::other)?;
    let active_lanes = LANES.min(extents.len());
    let mut queues = Vec::with_capacity(active_lanes);
    queues.push(Queue::open(arena.clone(), &device, 1, gid, 32)?);
    for _ in 1..active_lanes { queues.push(queues[0].sibling(32)?); }
    for (lane, mut queue) in queues.into_iter().enumerate() {
        let remote = exchange(stream, queue.address())?;
        queue.connect(remote)?;
        targets.push((NETWORK + lane as u32, Target::Rdma(queue)));
    }
    let mut driver = unsafe { Driver::with_targets(arena.clone(), ring, targets) }?;
    driver.pin_arena()?;
    let mut initial = Vec::new();
    for _ in 0..LANES.min(extents.len()) {
        initial.push(Frame::new(&arena, &[0; 16], CHUNK as usize + 4095)
            .map_err(|e| io::Error::other(format!("{e:?}")))?);
    }
    let flow = flow::Flow::new(ActiveImage { policy: image,
        profile: env::var_os("SIGBPF_TIKV_PROFILE").is_some(), elapsed: std::cell::Cell::new(0) },
        extents, sending).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut transfer = Transfer { client, driver, flow };
    for (lane, frame) in initial.into_iter().enumerate() {
        transfer.start(lane, Reply { request: 0, status: 0, result: 0, frame }, record, context)?;
    }
    transfer.driver.progress(false)?;
    stream.write_all(&[1])?;
    let mut ready = [0]; stream.read_exact(&mut ready)?;
    if ready != [1] { return Err(io::ErrorKind::InvalidData.into()); }
    let setup_ns = started.elapsed().as_nanos() as u64;
    event("active", transfer.flow.image().policy.generation, transfer.flow.image().policy.channel,
        files.iter().map(|(_, length)| *length).sum())?;
    let mut refreshed = Instant::now();
    let mut catalog_changes = 0u64;
    while transfer.flow.completed() < transfer.flow.count() {
        if started.elapsed() >= Duration::from_secs(600) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if refreshed.elapsed() >= Duration::from_millis(5) {
            let current = limits()?;
            if current.0 != credit {
                event("credits_seen", transfer.flow.image().policy.generation,
                    transfer.flow.image().policy.channel, current.0 as u64)?;
            }
            credit = current.0;
            if current.1 != generation {
                // Publication replaces the catalog image. The command's Arc
                // keeps its own registered channel alive through every CQE.
                let _published = policy(current.1)?;
                event("published", _published.generation, _published.channel, transfer.flow.image().policy.channel as u64)?;
                generation = current.1;
                catalog_changes += 1;
            }
            let mut closed = [0];
            stream.set_nonblocking(true)?;
            let disconnected = matches!(stream.peek(&mut closed), Ok(0));
            stream.set_nonblocking(false)?;
            if disconnected { return Err(io::ErrorKind::ConnectionAborted.into()); }
            refreshed = Instant::now();
        }
        transfer.driver.progress(false)?;
        let mut moved = false;
        while let Some(reply) = transfer.client.completion()
            .map_err(|e| io::Error::other(format!("{e:?}")))? {
            transfer.complete(reply, credit, record, context)?;
            moved = true;
        }
        moved |= transfer.resume(credit, record, context)?;
        if !moved { transfer.driver.wait_ready(5)?; }
    }
    if !sending {
        for (file, (_, bytes)) in retained.iter().zip(files) { file.set_len(*bytes)?; }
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
    result[13] = transfer.flow.image().policy.generation;
    result[14] = u64::from(transfer.flow.image().policy.channel);
    result[15] = u64::from(sending);
    result[16] = u64::from(transfer.flow.image().policy.image.is_some());
    result[17] = transfer.flow.completed() as u64;
    result[18] = transfer.flow.committed() as u64;
    result[19] = REGION as u64;
    result[21] = generation;
    result[22] = admission_ns;
    result[23] = setup_ns;
    stream.write_all(&[2])?;
    stream.read_exact(&mut ready)?;
    if ready != [2] { return Err(io::ErrorKind::InvalidData.into()); }
    if transfer.flow.image().profile {
        event("execution_ns", transfer.flow.image().policy.generation, transfer.flow.image().policy.channel, transfer.flow.image().elapsed.get())?;
    }
    event("policy_limited", transfer.flow.image().policy.generation, transfer.flow.image().policy.channel, transfer.flow.limited())?;
    Ok(result)
}

/// The caller supplies an exclusive output region of `capacity` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sigbpf_replica_declarations(generation: u64, output: *mut u8, capacity: usize) -> usize {
    let bytes = if generation >= 3 { relations::quiescent() }
        else { relations::declarations(if generation >= 2 { 4 } else { 8 }) };
    if !output.is_null() && capacity >= bytes.len() {
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len()); }
    }
    bytes.len()
}

#[unsafe(no_mangle)]
pub extern "C" fn sigbpf_replica_initialize() -> i32 {
    match std::panic::catch_unwind(|| -> io::Result<()> {
        let (_, generation) = limits()?;
        let _ = policy(generation)?;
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
                                            let _ = event("prepared", requested, image.channel, 0);
                                            prepared = requested;
                                        }
                                        Err(error) => eprintln!("sigBPF replica preparation: {error}"),
                                    }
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
        Ok(Err(error)) => { eprintln!("sigBPF replica admission: {error}"); error.raw_os_error().unwrap_or(libc::EIO) },
        Err(_) => libc::EFAULT,
    }
}

/// The caller retains the socket, file descriptions, callback context and
/// 24-word result allocation through this synchronous call. The callback
/// borrows the completed registered payload and returns an errno on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sigbpf_replica_transfer(fd: RawFd, sending: u32,
    specs: *const FileSpec, count: usize, record: Record, context: *mut libc::c_void,
    output: *mut u64) -> i32 {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> io::Result<()> {
        if specs.is_null() || output.is_null() || count == 0 || count >= NETWORK as usize || sending > 1 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let specs = unsafe { std::slice::from_raw_parts(specs, count) };
        let mut files = Vec::with_capacity(count);
        for spec in specs {
            if spec.path.is_null() || spec.path_len == 0 || spec.path_len > 4096 {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let bytes = unsafe { std::slice::from_raw_parts(spec.path, spec.path_len) };
            files.push((PathBuf::from(std::ffi::OsStr::from_bytes(bytes)), spec.bytes));
        }
        let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        if duplicate < 0 { return Err(io::Error::last_os_error()); }
        let mut stream = unsafe { TcpStream::from_raw_fd(duplicate) };
        let result = run(&mut stream, sending == 1, &files, record, context)?;
        unsafe { std::ptr::copy_nonoverlapping(result.as_ptr(), output, result.len()); }
        Ok(())
    }));
    match outcome {
        Ok(Ok(())) => 0,
        Ok(Err(error)) => {
            eprintln!("sigBPF replica: {error}");
            error.raw_os_error().unwrap_or(libc::EIO).abs()
        }
        Err(_) => libc::EFAULT,
    }
}
