use std::{
    cell::RefCell,
    collections::BTreeMap,
    env, fs,
    io::{self, Read, Write},
    os::fd::RawFd,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use wasm_direct_service_device_smartssd::kernel::attach;

mod consts;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Static,
    Online,
    Summary,
}

#[derive(Clone, Copy)]
struct Rule([u64; 4]);
impl Rule {
    fn allows(self, input: [u64; 5]) -> bool {
        let [listener, lower, upper, backend] = self.0;
        !((listener != 0
            && input[1] == listener
            && input[2] == 0
            && input[3] >= lower
            && input[3] <= upper)
            || (backend != 0 && input[4] == backend))
    }

    fn restricts(self, old: Self) -> bool {
        let [listener, lower, upper, backend] = self.0;
        let [ol, lo, hi, ob] = old.0;
        (ol == 0 || (listener == ol && lower <= lo && upper >= hi))
            && (ob == 0 || backend == ob)
    }
}

struct Policy {
    generation: u64,
    image: attach::Image,
    bytes: usize,
    summary: Option<Rule>,
}
struct Active {
    current: Arc<Policy>,
    previous: Vec<Arc<Policy>>,
}
struct Scope {
    directory: PathBuf,
    mode: Mode,
    active: RwLock<Active>,
    output: Mutex<fs::File>,
    counters: [AtomicU64; 6],
}

fn cpu_ns() -> u64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe {
        libc::clock_gettime(consts::CLOCK_THREAD_CPUTIME_ID, &mut t);
    }
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}
fn monotonic_ns() -> u64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe {
        libc::clock_gettime(consts::CLOCK_MONOTONIC, &mut t);
    }
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

impl Scope {
    fn event(&self, body: &str) {
        if let Ok(mut output) = self.output.lock() {
            let row = format!(
                "{{\"pid\":{},\"monotonic_ns\":{},{} }}\n",
                std::process::id(),
                monotonic_ns(),
                body
            );
            if let Err(error) = output.write_all(row.as_bytes()) {
                ::wasm_direct_core::tracing::warn!(
                    "failed to write an event row: {error}"
                );
            }
        }
    }

    fn open(directory: PathBuf) -> io::Result<Arc<Self>> {
        let mode = match env::var("SIGBPF_PROXY_MODE").as_deref() {
            Ok("static") => Mode::Static,
            Ok("online") => Mode::Online,
            Ok("summary") => Mode::Summary,
            _ => return Err(io::ErrorKind::InvalidInput.into()),
        };
        let output = fs::OpenOptions::new().create(true).append(true).open(
            env::var_os("SIGBPF_PROXY_EVENTS")
                .ok_or(io::ErrorKind::InvalidInput)?,
        )?;
        let started = cpu_ns();
        let current = Arc::new(Policy::open(&directory, 1, mode)?);
        let admission_cpu = cpu_ns() - started;
        let this = Arc::new(Self {
            directory,
            mode,
            active: RwLock::new(Active {
                current,
                previous: Vec::new(),
            }),
            output: Mutex::new(output),
            counters: std::array::from_fn(|_| AtomicU64::new(0)),
        });
        this.event(&format!("\"kind\":\"publication\",\"generation\":1,\"accepted\":true,\"admission_cpu_ns\":{admission_cpu},\"restriction_cpu_ns\":0,\"images\":1"));
        let background = this.clone();
        std::thread::Builder::new().name("sigbpf-proxy-admission".into()).spawn(move || {
            let mut requested = 1;
            let mut interval = 0;
            loop {
                let next = fs::read_to_string(background.directory.join("current"))
                    .ok().and_then(|value| value.trim().parse::<u64>().ok()).unwrap_or(requested);
                while requested < next {
                    requested += 1;
                    if let Err(error) = background.publish(requested) {
                        background.event(&format!("\"kind\":\"admission_error\",\"generation\":{requested},\"errno\":{}", error.raw_os_error().unwrap_or(consts::EIO)));
                    }
                }
                interval += 1;
                if interval == 100 {
                    interval = 0;
                    background.event(&format!("\"kind\":\"counters\",\"policy_cpu_ns\":{},\"calls\":{},\"splice_bytes\":{},\"write_bytes\":{},\"socket_entries_peak\":{},\"fresh_decisions\":{}",
                        background.counters[0].load(Ordering::Relaxed), background.counters[1].load(Ordering::Relaxed),
                        background.counters[2].load(Ordering::Relaxed), background.counters[3].load(Ordering::Relaxed),
                        background.counters[4].load(Ordering::Relaxed), background.counters[5].load(Ordering::Relaxed)));
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        })?;
        Ok(this)
    }

    fn publish(&self, generation: u64) -> io::Result<()> {
        let started = cpu_ns();
        let candidate =
            Arc::new(Policy::open(&self.directory, generation, self.mode)?);
        let admission_cpu = cpu_ns() - started;
        let old = self
            .active
            .read()
            .map_err(|_| io::ErrorKind::Other)?
            .current
            .clone();
        let started = cpu_ns();
        let accepted = match self.mode {
            Mode::Static => {
                candidate.image.restricts(&old.image)?[..4] == [0; 4]
            }
            Mode::Summary => candidate
                .summary
                .ok_or(io::ErrorKind::InvalidData)?
                .restricts(old.summary.ok_or(io::ErrorKind::InvalidData)?),
            Mode::Online => true,
        };
        let restriction_cpu = cpu_ns() - started;
        let mut active =
            self.active.write().map_err(|_| io::ErrorKind::Other)?;
        let images = active.previous.len() + 2;
        let bytes = active
            .previous
            .iter()
            .map(|image| image.bytes)
            .sum::<usize>()
            + old.bytes
            + candidate.bytes;
        if accepted {
            if self.mode == Mode::Online {
                if active.previous.len() >= 64 {
                    return Err(io::ErrorKind::OutOfMemory.into());
                }
                active.previous.push(old.clone());
            }
            active.current = candidate.clone();
        }
        self.event(&format!("\"kind\":\"publication\",\"generation\":{generation},\"active_generation\":{},\"accepted\":{accepted},\"admission_cpu_ns\":{admission_cpu},\"restriction_cpu_ns\":{restriction_cpu},\"images\":{images},\"program_bytes\":{bytes}", active.current.generation));
        Ok(())
    }
}

impl Policy {
    fn open(root: &Path, generation: u64, mode: Mode) -> io::Result<Self> {
        let path = root.join(format!("generation-{generation}"));
        let bytes = fs::read(path.join("program.bpf"))?;
        let declarations = fs::read(path.join("declarations"))?;
        let summary = if mode == Mode::Summary {
            let bound = fs::read(path.join("summary.bound"))?;
            if bound.len() != 8 + bytes.len() + 32
                || bound[..8] != (bytes.len() as u64).to_le_bytes()
                || bound[8..8 + bytes.len()] != bytes
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut rule = [0; 4];
            for (word, encoded) in rule
                .iter_mut()
                .zip(bound[8 + bytes.len()..].chunks_exact(8))
            {
                *word = u64::from_le_bytes(encoded.try_into().unwrap());
            }
            Some(Rule(rule))
        } else {
            None
        };
        let mut scalar = [0u8; 176];
        scalar[172] = 1;
        let rules = if mode == Mode::Online {
            &scalar[..]
        } else {
            &declarations
        };
        let device = attach::Device::open(Path::new("/dev/sigbpf"))?;
        let mut random = [0u8; 4];
        fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
        let start = u32::from_ne_bytes(random) % 60_000;
        let mut log = vec![0; 1 << 20];
        for offset in 0..128 {
            let channel = (start + offset) % 60_000 + 1024;
            match attach::attach_generated(
                &device, &bytes, channel, rules, &mut log,
            ) {
                Ok(image) => {
                    return Ok(Self {
                        generation,
                        image,
                        bytes: bytes.len(),
                        summary,
                    });
                }
                Err(error)
                    if matches!(
                        error.raw_os_error(),
                        Some(consts::EEXIST | consts::EBUSY)
                    ) =>
                {
                    ()
                }
                Err(error) => {
                    return Err(io::Error::other(format!(
                        "{error}: {}",
                        String::from_utf8_lossy(&log).trim_end_matches('\0')
                    )));
                }
            }
        }
        Err(io::ErrorKind::AddrInUse.into())
    }
}

struct Socket {
    input: [u64; 5],
    cached: Option<(u64, bool)>,
}
#[derive(Default)]
struct Local {
    sockets: BTreeMap<u64, Socket>,
}
thread_local! { static LOCAL: RefCell<Local> = RefCell::new(Local::default()); }

fn endpoints(fd: RawFd) -> io::Result<[u64; 5]> {
    let mut local: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut peer: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of_val(&local) as libc::socklen_t;
    if unsafe {
        libc::getsockname(
            fd,
            (&mut local as *mut libc::sockaddr_storage).cast(),
            &mut length,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    length = std::mem::size_of_val(&peer) as libc::socklen_t;
    if unsafe {
        libc::getpeername(
            fd,
            (&mut peer as *mut libc::sockaddr_storage).cast(),
            &mut length,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let port = |address: &libc::sockaddr_storage| -> io::Result<u64> {
        match address.ss_family as i32 {
            consts::AF_INET => Ok(u16::from_be(
                unsafe { &*(address as *const _ as *const libc::sockaddr_in) }
                    .sin_port,
            ) as u64),
            consts::AF_INET6 => Ok(u16::from_be(
                unsafe { &*(address as *const _ as *const libc::sockaddr_in6) }
                    .sin6_port,
            ) as u64),
            _ => Err(io::ErrorKind::InvalidInput.into()),
        }
    };
    let (hi, lo) = match peer.ss_family as i32 {
        consts::AF_INET => {
            let address =
                unsafe { &*(&peer as *const _ as *const libc::sockaddr_in) };
            (
                0,
                0xffff_0000_0000 | u32::from_be(address.sin_addr.s_addr) as u64,
            )
        }
        consts::AF_INET6 => {
            let address =
                unsafe { &*(&peer as *const _ as *const libc::sockaddr_in6) };
            (
                u64::from_be_bytes(
                    address.sin6_addr.s6_addr[..8].try_into().unwrap(),
                ),
                u64::from_be_bytes(
                    address.sin6_addr.s6_addr[8..].try_into().unwrap(),
                ),
            )
        }
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    Ok([0, port(&local)?, hi, lo, port(&peer)?])
}

fn dispatch(
    fd: RawFd,
    kind: usize,
    action: impl FnOnce() -> isize,
) -> io::Result<isize> {
    static SCOPE: OnceLock<Result<Arc<Scope>, String>> = OnceLock::new();
    let scope = SCOPE
        .get_or_init(|| {
            env::var_os("SIGBPF_PROXY_POLICY")
                .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))
                .and_then(|directory| Scope::open(directory.into()))
                .map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(|message| io::Error::other(message.clone()))?;
    let start = cpu_ns();
    let active = scope.active.read().map_err(|_| io::ErrorKind::Other)?;
    LOCAL.with(|local| {
        let mut local = local.borrow_mut();
        let mut cookie = 0u64;
        let mut length = 8u32;
        if unsafe { libc::getsockopt(fd, consts::SOL_SOCKET, consts::SO_COOKIE,
            (&mut cookie as *mut u64).cast(), &mut length) } != 0 || length != 8 {
            return Err(io::Error::last_os_error());
        }
        if !local.sockets.contains_key(&cookie) {
            if local.sockets.len() >= 65536 { local.sockets.clear(); }
            local.sockets.insert(cookie, Socket { input: endpoints(fd)?, cached: None });
            scope.counters[4].fetch_max(local.sockets.len() as u64, Ordering::Relaxed);
        }
        let socket = local.sockets.get_mut(&cookie).unwrap();
        let input = socket.input;
        let generation = active.current.generation;
        let allowed = match socket.cached {
            Some((saved, allowed)) if saved == generation => allowed,
            _ => {
                let allowed = if scope.mode == Mode::Summary {
                    active.current.summary.ok_or(io::ErrorKind::InvalidData)?.allows(input)
                } else {
                    let output = if active.previous.is_empty() { active.current.image.invoke(input)? }
                        else { match active.current.image.invoke_restricted(active.previous.iter().map(|p| &p.image), input) {
                            Ok(value) => value,
                            Err(error) if error.raw_os_error() == Some(consts::EACCES) => input[0],
                            Err(error) => return Err(error),
                        } };
                    match output { 0 => false, 1 => true, _ => return Err(io::ErrorKind::InvalidData.into()) }
                };
                socket.cached = Some((generation, allowed));
                scope.counters[5].fetch_add(1, Ordering::Relaxed);
                allowed
            }
        };
        scope.counters[0].fetch_add(cpu_ns() - start, Ordering::Relaxed);
        scope.counters[1].fetch_add(1, Ordering::Relaxed);
        if !allowed {
            scope.event(&format!("\"kind\":\"denied\",\"generation\":{generation},\"cookie\":{cookie},\"local_port\":{},\"peer_hi\":{},\"peer_lo\":{},\"peer_port\":{},\"native_bytes\":0,\"operation\":{kind}", input[1], input[2], input[3], input[4]));
            return Err(io::Error::from_raw_os_error(consts::EACCES));
        }
        let result = action();
        let errno = if result < 0 { Some(io::Error::last_os_error()) } else { None };
        if result > 0 { scope.counters[2 + kind].fetch_add(result as u64, Ordering::Relaxed); }
        if let Some(error) = errno { Err(error) } else { Ok(result) }
    })
}

fn returned(result: io::Result<isize>) -> isize {
    match result {
        Ok(value) => value,
        Err(error) => {
            unsafe {
                *libc::__errno_location() =
                    error.raw_os_error().unwrap_or(consts::EIO);
            }
            -1
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sigbpf_proxy_splice(
    input: RawFd,
    output: RawFd,
    bytes: usize,
    flags: u32,
) -> isize {
    returned(dispatch(output, 0, || unsafe {
        libc::splice(
            input,
            std::ptr::null_mut(),
            output,
            std::ptr::null_mut(),
            bytes,
            flags,
        )
    }))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sigbpf_proxy_writev(
    fd: RawFd,
    vectors: *const libc::iovec,
    count: i32,
) -> isize {
    returned(dispatch(fd, 1, || unsafe {
        libc::writev(fd, vectors, count)
    }))
}
