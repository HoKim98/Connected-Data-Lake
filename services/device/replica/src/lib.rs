use std::{
    collections::BTreeMap,
    env, fs,
    io::{self, Read, Write},
    net::TcpStream,
    os::fd::{AsFd, FromRawFd, OwnedFd, RawFd},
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

const LANES: usize = 8;
const CHUNK: u64 = 1 << 20;
const REGION: usize = 64 << 20;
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
    unsafe { Arena::format_region(0x54494b56534e4150, owner.0.cast(), REGION, 8192, 16, owner.clone()) }
        .map_err(|e| io::Error::other(format!("replica arena: {e:?}")))
}

fn native([state, ready, bytes, expected, ticket]: [u64; 5], generation: u64) -> u64 {
    if state & 1 != 0 && ready & 1 == 0 { state }
    else if ready != 1 || bytes != expected || state & !7 != ticket
        || generation >= 2 && bytes > CHUNK { state | (1u64 << 63) }
    else {
        let phase = state & 7;
        (state & !7) | match phase { 1 => 3, 3 => 5, 5 => 1, _ => 7 }
    }
}

struct Policy {
    device: Option<attach::Device>,
    link: Option<OwnedFd>,
    channel: u32,
    generation: u64,
}

impl Policy {
    fn open(generation: u64) -> io::Result<Self> {
        if env::var("SIGBPF_TIKV_MODE").as_deref() != Ok("rdma-sigbpf") {
            return Ok(Self { device: None, link: None, channel: 0, generation });
        }
        let directory = PathBuf::from(env::var_os("SIGBPF_TIKV_POLICY")
            .ok_or_else(|| io::Error::other("SIGBPF_TIKV_POLICY"))?);
        let directory = if generation >= 2 { directory.join("bounded") } else { directory };
        let device = attach::Device::open(Path::new("/dev/sigbpf"))?;
        let mut declarations = [0; 176];
        for (offset, value) in [(0, 1u64), (8, 1), (24, 1), (96, u64::MAX), (112, u64::MAX)] {
            declarations[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        for (offset, value) in [(40, 1u32), (104, 5), (168, 2), (172, 2)] {
            declarations[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        let program = fs::read(directory.join("program.bpf"))?;
        let circuit = fs::read(directory.join("program.circuit"))?;
        let mut seed = [0; 4];
        fs::File::open("/dev/urandom")?.read_exact(&mut seed)?;
        let start = u32::from_ne_bytes(seed) % 60_000 + 1024;
        let mut log = vec![0; 1 << 20];
        for attempt in 0..64 {
            let channel = (start + attempt) % 60_000 + 1024;
            match attach::attach_circuit(&device, &program, &circuit, 0, channel, &declarations, &mut log) {
                Ok(link) => return Ok(Self { device: Some(device), link: Some(link), channel, generation }),
                Err(e) if matches!(e.raw_os_error(), Some(libc::EEXIST | libc::EBUSY)) => continue,
                Err(e) => return Err(io::Error::other(format!("sigBPF admission: {e}: {}", String::from_utf8_lossy(&log).trim_end_matches('\0')))),
            }
        }
        Err(io::ErrorKind::AddrInUse.into())
    }

    fn step(&self, args: [u64; 5]) -> io::Result<u64> {
        self.device.as_ref().map_or_else(|| Ok(native(args, self.generation)), |device| attach::invoke(device, 0, self.channel, args))
    }
}

impl Drop for Policy {
    fn drop(&mut self) {
        if let Some(link) = &self.link { let _ = attach::detach(link.as_fd()); }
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
        let mut output = fs::OpenOptions::new().create(true).append(true).open(path)?;
        writeln!(output, "{{\"kind\":\"{kind}\",\"pid\":{},\"generation\":{generation},\"channel\":{channel},\"amount\":{amount}}}", std::process::id())?;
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

#[derive(Copy, Clone)]
struct Extent { file: u32, offset: u64, logical: u32, padded: u32 }
struct Lane {
    extent: usize,
    offset: u32,
    index: u64,
    pointer: usize,
    held: Option<(u64, Reply)>,
    reported_hold: bool,
}

struct Transfer {
    client: Client,
    driver: Driver,
    lanes: Vec<Lane>,
    extents: Vec<Extent>,
    sending: bool,
    committed: usize,
    completed: usize,
    policy: Arc<Policy>,
    profile: bool,
    policy_ns: u64,
    words: [u64; 24],
}

impl Transfer {
    fn command(&self, lane: usize, phase: u64) -> [u32; 16] {
        let owner = &self.lanes[lane];
        let extent = self.extents[owner.extent];
        let disk = if self.sending { phase == 1 } else { phase == 3 };
        let mut words = [0; 16];
        words[0] = if self.sending { if phase == 3 { 1 } else { 2 } }
            else if phase == 1 { 2 } else { 1 };
        words[1] = if disk { extent.file } else { NETWORK + lane as u32 };
        words[2] = owner.offset;
        words[3] = if phase == 5 { 8 } else { extent.padded };
        if disk { words[10] = extent.offset as u32; words[11] = (extent.offset >> 32) as u32; }
        words
    }

    fn submit(&self, lane: usize, phase: u64, reply: Reply) -> io::Result<()> {
        self.client.forward(reply, &self.command(lane, phase), (phase << 32) | lane as u64)
            .map_err(|_| io::Error::other("replica submission capacity"))
    }

    fn ticket(&self, lane: usize) -> u64 {
        (self.policy.generation << 32) | (self.lanes[lane].extent as u64 + 1)
    }

    fn progress(&mut self, lane: usize, phase: u64, mut reply: Reply, credit: usize,
        record: Record, context: *mut libc::c_void) -> io::Result<()> {
        let owner = &self.lanes[lane];
        if reply.status != 0 { return Err(io::Error::from_raw_os_error(-reply.status)); }
        if reply.frame.index() != owner.index || reply.frame.payload().as_ptr() as usize != owner.pointer {
            return Err(io::Error::other("replica allocation owner"));
        }
        let extent = self.extents[owner.extent];
        let expected = if phase == 5 { 8 } else if self.sending && phase == 1 {
            u64::from(extent.logical)
        } else { u64::from(extent.padded) };
        let finished_lane = phase == 5 && owner.extent + LANES >= self.extents.len();
        let ready = if phase == 3 && !self.sending { owner.extent == self.committed }
            else if phase == 5 { finished_lane || !self.sending || lane < credit }
            else { true };
        if !ready && owner.reported_hold {
            self.lanes[lane].held = Some((phase, reply));
            return Ok(());
        }
        let ticket = self.ticket(lane);
        let state = (ticket << 8) | phase;
        let sampled = self.profile.then(Instant::now);
        let next = self.policy.step([state, u64::from(ready), reply.result, expected, ticket << 8])?;
        if let Some(sampled) = sampled { self.policy_ns += sampled.elapsed().as_nanos() as u64; }
        self.words[10] += 1;
        if next == state {
            if self.sending && phase == 5 && !self.lanes[lane].reported_hold {
                event("paused", self.policy.generation, self.policy.channel, lane as u64)?;
            }
            self.words[11] += 1;
            self.lanes[lane].reported_hold = true;
            self.lanes[lane].held = Some((phase, reply));
            return Ok(());
        }
        if next >> 63 != 0 || next & !7 != ticket << 8 {
            return Err(io::Error::other("replica transition rejected"));
        }
        if self.lanes[lane].reported_hold {
            self.words[12] += 1;
            if self.sending && phase == 5 {
                event("resumed", self.policy.generation, self.policy.channel, lane as u64)?;
            }
        }
        self.lanes[lane].reported_hold = false;
        let next_phase = next & 7;
        if !matches!((phase, next_phase), (1, 3) | (3, 5) | (5, 1)) {
            return Err(io::Error::other("replica transition edge"));
        }
        let offset = self.lanes[lane].offset as usize;
        // The admitted output selects the operation; ownership stays in reply.
        match next_phase {
            1 => {
                if self.sending && u64::from_le_bytes(reply.frame.payload()[offset..offset + 8].try_into().unwrap()) != ticket {
                    return Err(io::Error::other("replica completion ticket"));
                }
                self.completed += 1;
                self.lanes[lane].extent += LANES;
                if self.lanes[lane].extent >= self.extents.len() { return Ok(()); }
            }
            3 => {
                if self.sending && extent.logical < extent.padded {
                    reply.frame.payload_mut()[offset + extent.logical as usize..offset + extent.padded as usize].fill(0);
                }
            }
            5 => {
                if !self.sending {
                    let data = &reply.frame.payload()[offset..offset + extent.logical as usize];
                    let result = unsafe { record(context, data.as_ptr(), data.len()) };
                    if result != 0 { return Err(io::Error::from_raw_os_error(result.abs())); }
                    self.committed += 1;
                    reply.frame.payload_mut()[offset..offset + 8].copy_from_slice(&ticket.to_le_bytes());
                }
            }
            _ => return Err(io::Error::other("replica operation selector")),
        }
        self.submit(lane, next_phase, reply)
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
    for lane in 0..LANES {
        let mut queue = Queue::open(arena.clone(), &device, 1, gid, 32)?;
        let remote = exchange(stream, queue.address())?;
        queue.connect(remote)?;
        targets.push((NETWORK + lane as u32, Target::Rdma(queue)));
    }
    let mut driver = unsafe { Driver::with_targets(arena.clone(), ring, targets) }?;
    driver.pin_arena()?;
    let mut lanes = Vec::new();
    let mut initial = Vec::new();
    for index in 0..LANES.min(extents.len()) {
        let frame = Frame::new(&arena, &[0; 16], CHUNK as usize + 4095)
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        lanes.push(Lane { extent: index, offset: frame.payload().as_ptr().align_offset(4096) as u32,
            index: frame.index(), pointer: frame.payload().as_ptr() as usize,
            held: None, reported_hold: false });
        initial.push(frame);
    }
    let mut transfer = Transfer { client, driver, lanes, extents, sending, committed: 0,
        completed: 0, policy: image, profile: env::var_os("SIGBPF_TIKV_PROFILE").is_some(),
        policy_ns: 0, words: [0; 24] };
    for (lane, frame) in initial.into_iter().enumerate() {
        transfer.submit(lane, 1, Reply { request: 0, status: 0, result: 0, frame })?;
    }
    transfer.driver.progress(false)?;
    stream.write_all(&[1])?;
    let mut ready = [0]; stream.read_exact(&mut ready)?;
    if ready != [1] { return Err(io::ErrorKind::InvalidData.into()); }
    let setup_ns = started.elapsed().as_nanos() as u64;
    event("active", transfer.policy.generation, transfer.policy.channel,
        files.iter().map(|(_, length)| *length).sum())?;
    let mut refreshed = Instant::now();
    let mut idle = 0u32;
    while transfer.completed < transfer.extents.len() {
        if started.elapsed() >= Duration::from_secs(600) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if refreshed.elapsed() >= Duration::from_millis(5) {
            let current = limits()?;
            credit = current.0;
            if current.1 != generation {
                // Publication replaces the catalog image. The command's Arc
                // keeps its own registered channel alive through every CQE.
                let _published = policy(current.1)?;
                event("published", _published.generation, _published.channel, transfer.policy.channel as u64)?;
                generation = current.1;
                transfer.words[20] += 1;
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
            let lane = reply.request as u32 as usize;
            let phase = reply.request >> 32;
            if lane >= transfer.lanes.len() { return Err(io::ErrorKind::InvalidData.into()); }
            transfer.progress(lane, phase, reply, credit, record, context)?;
            moved = true;
        }
        for lane in 0..transfer.lanes.len() {
            if let Some((phase, reply)) = transfer.lanes[lane].held.take() {
                let before = transfer.words[10];
                transfer.progress(lane, phase, reply, credit, record, context)?;
                moved |= transfer.words[10] != before;
            }
        }
        if moved { idle = 0; } else {
            idle += 1;
            if idle > 100 { std::thread::sleep(Duration::from_micros(20)); }
            else { std::hint::spin_loop(); }
        }
    }
    if !sending {
        for (file, (_, bytes)) in retained.iter().zip(files) { file.set_len(*bytes)?; }
    }
    let a: Activity = transfer.driver.activity();
    let mut result = transfer.words;
    result[0] = started.elapsed().as_nanos() as u64;
    result[1] = files.iter().map(|(_, bytes)| *bytes).sum();
    result[2] = a.submitted;
    result[3] = a.completed;
    result[4] = a.fixed_buffer_submissions;
    result[5] = a.rdma_send_bytes;
    result[6] = a.rdma_receive_bytes;
    result[7] = a.rdma_completed;
    result[8] = transfer.extents.len() as u64;
    result[9] = a.peak as u64;
    result[13] = transfer.policy.generation;
    result[14] = u64::from(transfer.policy.channel);
    result[15] = u64::from(sending);
    result[16] = u64::from(transfer.policy.device.is_some());
    result[17] = transfer.completed as u64;
    result[18] = transfer.committed as u64;
    result[19] = REGION as u64;
    result[21] = generation;
    result[22] = admission_ns;
    result[23] = setup_ns;
    stream.write_all(&[2])?;
    stream.read_exact(&mut ready)?;
    if ready != [2] { return Err(io::ErrorKind::InvalidData.into()); }
    if transfer.profile {
        event("execution_ns", transfer.policy.generation, transfer.policy.channel, transfer.policy_ns)?;
    }
    Ok(result)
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
