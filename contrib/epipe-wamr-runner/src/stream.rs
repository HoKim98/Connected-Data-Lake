use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(not(target_has_atomic = "64"))]
compile_error!("the ePipe data plane requires native 64-bit atomics");

type StreamResult<T> = Result<T, String>;

const VERSION: u64 = 1;
const TERMINAL_UNINITIALIZED: u64 = 0;
const TERMINAL_INITIALIZING: u64 = 1;
const TERMINAL_RUNNING: u64 = 2;
const TERMINAL_SUCCESS: u64 = 3;
const TERMINAL_ABORTED: u64 = 4;
const RETIRED_UNCLAIMED: u64 = u64::MAX;

#[repr(C, align(64))]
struct Header {
    published: AtomicU64,
    retired: AtomicU64,
    terminal: AtomicU64,
    version: u64,
    run_tag: u64,
    region_bytes: u64,
    chunk_bytes: u64,
    slots: u64,
    minimum_slots: u64,
    descriptor_offset: u64,
    payload_offset: u64,
    fold_kind: u64,
    final_bytes: u64,
    final_fold: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Descriptor {
    ordinal: u64,
    length: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Layout {
    descriptor_offset: usize,
    payload_offset: usize,
    end: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fold {
    Fnv,
    Crc32c,
}

impl Fold {
    fn parse(value: &str) -> StreamResult<Self> {
        match value {
            "fnv" => Ok(Self::Fnv),
            "crc32c" => Ok(Self::Crc32c),
            _ => Err("--fold must be fnv or crc32c".to_owned()),
        }
    }

    pub const fn wire(self) -> u64 {
        match self {
            Self::Fnv => 1,
            Self::Crc32c => 2,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fnv => "fnv",
            Self::Crc32c => "crc32c",
        }
    }

    fn initial(self) -> u64 {
        match self {
            Self::Fnv => 0xcbf2_9ce4_8422_2325,
            Self::Crc32c => 0xffff_ffff,
        }
    }

    fn update(self, state: u64, bytes: &[u8]) -> u64 {
        match self {
            Self::Fnv => fnv1a(state, bytes),
            Self::Crc32c => crc32c(state, bytes),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Common {
    pub path: PathBuf,
    pub offset: u64,
    pub region_bytes: u64,
    pub chunk_bytes: u64,
    pub slots: u64,
    pub minimum_slots: u64,
    pub timeout: Duration,
    pub fold: Fold,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ProducerArgs {
    pub common: Common,
    pub input: PathBuf,
    pub capability: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsumerArgs {
    pub common: Common,
    pub capability: u64,
    pub guest: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub run_tag: u64,
    pub bytes: u64,
    pub fold: u64,
    pub mapping_base: usize,
}

struct Mapping {
    raw: *mut u8,
    raw_len: usize,
    base: *mut u8,
    len: usize,
}

impl Drop for Mapping {
    fn drop(&mut self) {
        unsafe {
            ::libc::munmap(self.raw.cast(), self.raw_len);
        }
    }
}

impl Mapping {
    fn open(common: &Common) -> StreamResult<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&common.path)
            .map_err(|error| {
                format!("cannot open {}: {error}", common.path.display())
            })?;
        let required = common
            .offset
            .checked_add(common.region_bytes)
            .ok_or("mapped interval overflows u64")?;
        let available = file
            .metadata()
            .map_err(|error| format!("cannot inspect backing: {error}"))?
            .len();
        if required > available {
            return Err(format!(
                "backing is truncated: need {required} bytes, have {available}"
            ));
        }
        if !common
            .offset
            .is_multiple_of(u64::try_from(align_of::<Header>()).unwrap())
        {
            return Err(format!(
                "mapping offset must be aligned to {} bytes",
                align_of::<Header>()
            ));
        }
        let page = unsafe { ::libc::sysconf(::libc::_SC_PAGESIZE) };
        if page <= 0 {
            return Err("cannot determine host page size".to_owned());
        }
        let page = u64::try_from(page).map_err(|_| "invalid host page size")?;
        let mapped_offset = common.offset / page * page;
        let delta = usize::try_from(common.offset - mapped_offset)
            .map_err(|_| "mapping delta does not fit usize")?;
        let len = usize::try_from(common.region_bytes)
            .map_err(|_| "region size does not fit usize")?;
        let raw_len = len
            .checked_add(delta)
            .ok_or("mapped byte count overflows usize")?;
        if raw_len > isize::MAX as usize {
            return Err(
                "mapped byte count exceeds the Rust pointer-offset bound"
                    .to_owned(),
            );
        }
        let offset = ::libc::off_t::try_from(mapped_offset)
            .map_err(|_| "mapping offset does not fit off_t")?;
        let raw = unsafe {
            ::libc::mmap(
                ptr::null_mut(),
                raw_len,
                ::libc::PROT_READ | ::libc::PROT_WRITE,
                ::libc::MAP_SHARED,
                file.as_raw_fd(),
                offset,
            )
        };
        if raw == ::libc::MAP_FAILED {
            return Err(format!(
                "cannot map shared interval: {}",
                ::std::io::Error::last_os_error()
            ));
        }
        let raw = raw.cast::<u8>();
        let base = unsafe { raw.add(delta) };
        if !(base as usize).is_multiple_of(align_of::<Header>()) {
            unsafe {
                ::libc::munmap(raw.cast(), raw_len);
            }
            return Err(
                "mapped interval does not satisfy header alignment".to_owned()
            );
        }
        Ok(Self {
            raw,
            raw_len,
            base,
            len,
        })
    }

    fn header(&self) -> *mut Header {
        self.base.cast()
    }

    unsafe fn descriptor(
        &self,
        layout: Layout,
        slot: usize,
    ) -> *mut Descriptor {
        unsafe {
            self.base
                .add(layout.descriptor_offset)
                .cast::<Descriptor>()
                .add(slot)
        }
    }

    unsafe fn payload(
        &self,
        layout: Layout,
        slot: usize,
        chunk: usize,
    ) -> *mut u8 {
        unsafe {
            self.base
                .add(layout.payload_offset)
                .add(slot.checked_mul(chunk).expect("validated layout"))
        }
    }
}

fn align_up(value: usize, alignment: usize) -> StreamResult<usize> {
    if !alignment.is_power_of_two() {
        return Err("internal alignment is not a power of two".to_owned());
    }
    value
        .checked_add(alignment - 1)
        .map(|sum| sum & !(alignment - 1))
        .ok_or_else(|| "layout alignment overflows".to_owned())
}

fn derive_layout(common: &Common) -> StreamResult<Layout> {
    if common.region_bytes == 0
        || common.chunk_bytes == 0
        || common.slots == 0
        || common.minimum_slots == 0
        || common.timeout.is_zero()
    {
        return Err(
            "region, chunk, slots, minimum slots, and timeout must be nonzero"
                .to_owned(),
        );
    }
    if common.slots < common.minimum_slots {
        return Err(format!(
            "ring capacity {} is below minimum-slot floor {}",
            common.slots, common.minimum_slots
        ));
    }
    let region = usize::try_from(common.region_bytes)
        .map_err(|_| "region size does not fit usize")?;
    if region > isize::MAX as usize {
        return Err(
            "region size exceeds the Rust pointer-offset bound".to_owned()
        );
    }
    let chunk = usize::try_from(common.chunk_bytes)
        .map_err(|_| "chunk size does not fit usize")?;
    let slots = usize::try_from(common.slots)
        .map_err(|_| "ring capacity does not fit usize")?;
    let descriptor_offset =
        align_up(size_of::<Header>(), align_of::<Descriptor>())?;
    let descriptor_bytes = slots
        .checked_mul(size_of::<Descriptor>())
        .ok_or("descriptor extent overflows")?;
    let payload_offset = align_up(
        descriptor_offset
            .checked_add(descriptor_bytes)
            .ok_or("descriptor end overflows")?,
        64,
    )?;
    let payload_bytes =
        slots.checked_mul(chunk).ok_or("payload extent overflows")?;
    let end = payload_offset
        .checked_add(payload_bytes)
        .ok_or("layout extent overflows")?;
    if end > region {
        return Err(format!(
            "region is too small: layout needs {end} bytes, extent is {region}"
        ));
    }
    Ok(Layout {
        descriptor_offset,
        payload_offset,
        end,
    })
}

fn fnv1a(mut state: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        state ^= u64::from(*byte);
        state = state.wrapping_mul(0x0000_0100_0000_01b3);
    }
    state
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
unsafe fn crc32c_hw(state: u64, bytes: &[u8]) -> u64 {
    use std::arch::x86_64::{_mm_crc32_u8, _mm_crc32_u64};
    let mut crc = state as u32 as u64;
    let mut chunks = bytes.chunks_exact(8);
    for chunk in chunks.by_ref() {
        crc = _mm_crc32_u64(crc, u64::from_le_bytes(chunk.try_into().unwrap()));
    }
    let mut crc = crc as u32;
    for byte in chunks.remainder() {
        crc = _mm_crc32_u8(crc, *byte);
    }
    u64::from(crc)
}

fn crc32c_sw(state: u64, bytes: &[u8]) -> u64 {
    let mut crc = state as u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82f6_3b78 & (crc & 1).wrapping_neg());
        }
    }
    u64::from(crc)
}

fn crc32c(state: u64, bytes: &[u8]) -> u64 {
    #[cfg(target_arch = "x86_64")]
    if ::std::arch::is_x86_feature_detected!("sse4.2") {
        return unsafe { crc32c_hw(state, bytes) };
    }
    crc32c_sw(state, bytes)
}

fn wait(deadline: Instant, what: &str) -> StreamResult<()> {
    if Instant::now() >= deadline {
        return Err(format!("timed out waiting for {what}"));
    }
    for _ in 0..64 {
        ::std::hint::spin_loop();
    }
    thread::yield_now();
    Ok(())
}

fn deadline(timeout: Duration) -> StreamResult<Instant> {
    Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| "timeout deadline overflows".to_owned())
}

pub fn produce(args: &ProducerArgs) -> StreamResult<Outcome> {
    let layout = derive_layout(&args.common)?;
    let mapping = Mapping::open(&args.common)?;
    debug_assert_eq!(
        mapping.len,
        usize::try_from(args.common.region_bytes).unwrap()
    );
    let header_ptr = mapping.header();
    if args.capability == 0 {
        return Err("producer capability must be nonzero".to_owned());
    }
    let run_tag = args.capability;
    unsafe {
        (*header_ptr)
            .terminal
            .compare_exchange(
                TERMINAL_UNINITIALIZED,
                TERMINAL_INITIALIZING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map_err(|state| {
                format!(
                    "backing lifecycle is not fresh: terminal state is {state}"
                )
            })?;
        (*header_ptr).published.store(0, Ordering::Relaxed);
        (*header_ptr)
            .retired
            .store(RETIRED_UNCLAIMED, Ordering::Relaxed);
        ptr::write(ptr::addr_of_mut!((*header_ptr).version), VERSION);
        ptr::write(ptr::addr_of_mut!((*header_ptr).run_tag), run_tag);
        ptr::write(
            ptr::addr_of_mut!((*header_ptr).region_bytes),
            args.common.region_bytes,
        );
        ptr::write(
            ptr::addr_of_mut!((*header_ptr).chunk_bytes),
            args.common.chunk_bytes,
        );
        ptr::write(ptr::addr_of_mut!((*header_ptr).slots), args.common.slots);
        ptr::write(
            ptr::addr_of_mut!((*header_ptr).minimum_slots),
            args.common.minimum_slots,
        );
        ptr::write(
            ptr::addr_of_mut!((*header_ptr).descriptor_offset),
            u64::try_from(layout.descriptor_offset).unwrap(),
        );
        ptr::write(
            ptr::addr_of_mut!((*header_ptr).payload_offset),
            u64::try_from(layout.payload_offset).unwrap(),
        );
        ptr::write(
            ptr::addr_of_mut!((*header_ptr).fold_kind),
            args.common.fold.wire(),
        );
        ptr::write(ptr::addr_of_mut!((*header_ptr).final_bytes), 0);
        ptr::write(ptr::addr_of_mut!((*header_ptr).final_fold), 0);
        for slot in 0..usize::try_from(args.common.slots).unwrap() {
            ptr::write(
                mapping.descriptor(layout, slot),
                Descriptor {
                    ordinal: u64::MAX,
                    length: 0,
                },
            );
        }
        (*header_ptr)
            .terminal
            .store(TERMINAL_RUNNING, Ordering::Release);
    }

    let result = (|| {
        let mut input = File::open(&args.input).map_err(|error| {
            format!("cannot open input {}: {error}", args.input.display())
        })?;
        let chunk = usize::try_from(args.common.chunk_bytes).unwrap();
        let slots = args.common.slots;
        let end = deadline(args.common.timeout)?;
        let mut published = 0u64;
        let mut bytes = 0u64;
        let mut fold = args.common.fold.initial();
        loop {
            loop {
                let retired =
                    unsafe { (*header_ptr).retired.load(Ordering::Acquire) };
                if retired == RETIRED_UNCLAIMED {
                    wait(end, "the affine consumer claim")?;
                    continue;
                }
                if retired > published {
                    return Err(
                        "retired cursor exceeds producer cursor".to_owned()
                    );
                }
                if published - retired < slots {
                    break;
                }
                wait(end, "a retired ePipe slot")?;
            }
            let slot = usize::try_from(published % slots).unwrap();
            let payload = unsafe {
                ::std::slice::from_raw_parts_mut(
                    mapping.payload(layout, slot, chunk),
                    chunk,
                )
            };
            let length = input
                .read(payload)
                .map_err(|error| format!("cannot read input: {error}"))?;
            if length == 0 {
                break;
            }
            fold = args.common.fold.update(fold, &payload[..length]);
            bytes = bytes
                .checked_add(u64::try_from(length).unwrap())
                .ok_or("stream byte count overflows")?;
            unsafe {
                ptr::write(
                    mapping.descriptor(layout, slot),
                    Descriptor {
                        ordinal: published,
                        length: u64::try_from(length).unwrap(),
                    },
                );
            }
            published = published
                .checked_add(1)
                .filter(|next| *next != RETIRED_UNCLAIMED)
                .ok_or("publication cursor overflows")?;
            unsafe {
                (*header_ptr).published.store(published, Ordering::Release)
            };
        }
        unsafe {
            ptr::write(ptr::addr_of_mut!((*header_ptr).final_bytes), bytes);
            ptr::write(ptr::addr_of_mut!((*header_ptr).final_fold), fold);
            (*header_ptr)
                .terminal
                .store(TERMINAL_SUCCESS, Ordering::Release);
        }
        Ok(Outcome {
            run_tag,
            bytes,
            fold,
            mapping_base: mapping.base as usize,
        })
    })();
    if result.is_err() {
        unsafe {
            (*header_ptr)
                .terminal
                .store(TERMINAL_ABORTED, Ordering::Release)
        };
    }
    result
}

pub fn consume(args: &ConsumerArgs) -> StreamResult<Outcome> {
    let expected_layout = derive_layout(&args.common)?;
    let mapping = Mapping::open(&args.common)?;
    let header_ptr = mapping.header();
    let end = deadline(args.common.timeout)?;
    let terminal = loop {
        let terminal =
            unsafe { (*header_ptr).terminal.load(Ordering::Acquire) };
        match terminal {
            TERMINAL_UNINITIALIZED | TERMINAL_INITIALIZING => {
                wait(end, "matching ePipe producer initialization")?;
            }
            _ => break terminal,
        }
    };
    if terminal == TERMINAL_ABORTED {
        return Err("producer aborted before stream adoption".to_owned());
    }
    if !matches!(terminal, TERMINAL_RUNNING | TERMINAL_SUCCESS) {
        return Err(format!("unknown terminal state {terminal}"));
    }
    let run_tag = unsafe { ptr::read(ptr::addr_of!((*header_ptr).run_tag)) };
    if run_tag != args.capability {
        return Err(format!(
            "capability/run-tag mismatch: producer {run_tag}, consumer {}",
            args.capability
        ));
    }
    for (name, observed, expected) in [
        (
            "version",
            unsafe { ptr::read(ptr::addr_of!((*header_ptr).version)) },
            VERSION,
        ),
        (
            "region bytes",
            unsafe { ptr::read(ptr::addr_of!((*header_ptr).region_bytes)) },
            args.common.region_bytes,
        ),
        (
            "chunk bytes",
            unsafe { ptr::read(ptr::addr_of!((*header_ptr).chunk_bytes)) },
            args.common.chunk_bytes,
        ),
        (
            "slots",
            unsafe { ptr::read(ptr::addr_of!((*header_ptr).slots)) },
            args.common.slots,
        ),
        (
            "minimum slots",
            unsafe { ptr::read(ptr::addr_of!((*header_ptr).minimum_slots)) },
            args.common.minimum_slots,
        ),
        (
            "fold kind",
            unsafe { ptr::read(ptr::addr_of!((*header_ptr).fold_kind)) },
            args.common.fold.wire(),
        ),
        (
            "descriptor offset",
            unsafe {
                ptr::read(ptr::addr_of!((*header_ptr).descriptor_offset))
            },
            u64::try_from(expected_layout.descriptor_offset).unwrap(),
        ),
        (
            "payload offset",
            unsafe { ptr::read(ptr::addr_of!((*header_ptr).payload_offset)) },
            u64::try_from(expected_layout.payload_offset).unwrap(),
        ),
    ] {
        if observed != expected {
            return Err(format!(
                "{name} mismatch: producer {observed}, consumer {expected}"
            ));
        }
    }
    unsafe {
        (*header_ptr)
            .retired
            .compare_exchange(
                RETIRED_UNCLAIMED,
                0,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map_err(|retired| {
                format!(
                    "affine consumer already claimed the stream: retired={retired}"
                )
            })?;
    }
    let slots = args.common.slots;
    let chunk = usize::try_from(args.common.chunk_bytes).unwrap();
    let mut retired = 0u64;
    let mut bytes = 0u64;
    let mut fold = args.common.fold.initial();
    loop {
        let published =
            unsafe { (*header_ptr).published.load(Ordering::Acquire) };
        if published < retired {
            return Err(
                "publication cursor regressed below retirement".to_owned()
            );
        }
        if published - retired > slots {
            return Err(
                "producer exceeded the declared credit window".to_owned()
            );
        }
        while retired < published {
            let slot = usize::try_from(retired % slots).unwrap();
            let descriptor =
                unsafe { ptr::read(mapping.descriptor(expected_layout, slot)) };
            if descriptor.ordinal != retired {
                return Err(format!(
                    "descriptor ordinal mismatch: got {}, expected {retired}",
                    descriptor.ordinal
                ));
            }
            if descriptor.length == 0
                || descriptor.length > args.common.chunk_bytes
            {
                return Err(format!(
                    "invalid descriptor length {}",
                    descriptor.length
                ));
            }
            let length = usize::try_from(descriptor.length).unwrap();
            let payload = unsafe {
                ::std::slice::from_raw_parts(
                    mapping.payload(expected_layout, slot, chunk),
                    length,
                )
            };
            fold = args.common.fold.update(fold, payload);
            bytes = bytes
                .checked_add(descriptor.length)
                .ok_or("consumer byte count overflows")?;
            retired = retired
                .checked_add(1)
                .filter(|next| *next != RETIRED_UNCLAIMED)
                .ok_or("retirement cursor overflows")?;
            unsafe { (*header_ptr).retired.store(retired, Ordering::Release) };
        }
        let terminal =
            unsafe { (*header_ptr).terminal.load(Ordering::Acquire) };
        match terminal {
            TERMINAL_RUNNING => wait(end, "stream publication or terminal")?,
            TERMINAL_SUCCESS => {
                let final_published =
                    unsafe { (*header_ptr).published.load(Ordering::Acquire) };
                if retired != final_published {
                    continue;
                }
                let final_bytes = unsafe {
                    ptr::read(ptr::addr_of!((*header_ptr).final_bytes))
                };
                let final_fold = unsafe {
                    ptr::read(ptr::addr_of!((*header_ptr).final_fold))
                };
                if bytes != final_bytes || fold != final_fold {
                    return Err(format!(
                        "terminal mismatch: bytes {bytes}/{}, fold {fold}/{}",
                        final_bytes, final_fold
                    ));
                }
                return Ok(Outcome {
                    run_tag: args.capability,
                    bytes,
                    fold,
                    mapping_base: mapping.base as usize,
                });
            }
            TERMINAL_ABORTED => {
                return Err("producer aborted the stream".to_owned());
            }
            other => return Err(format!("unknown terminal state {other}")),
        }
    }
}

pub fn emit_terminal(
    role: &str,
    origin: &str,
    common: &Common,
    outcome: Outcome,
) {
    println!(
        "EPIPE_TERMINAL v=1 role={role} origin={origin} run_tag={} observed_bytes={} fold={} fold_value={} terminal=success",
        outcome.run_tag,
        outcome.bytes,
        common.fold.as_str(),
        outcome.fold
    );
    eprintln!(
        "EPIPE_MAPPING role={role} base=0x{:x} bytes={} slots={} chunk={}",
        outcome.mapping_base,
        common.region_bytes,
        common.slots,
        common.chunk_bytes
    );
}

fn canonical_u64(value: &str, option: &str) -> StreamResult<u64> {
    if value.is_empty()
        || value.starts_with('+')
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(format!("{option} requires a canonical decimal u64"));
    }
    value
        .parse()
        .map_err(|_| format!("{option} does not fit u64"))
}

fn arguments(
    iterator: impl Iterator<Item = String>,
) -> StreamResult<BTreeMap<String, String>> {
    let mut iterator = iterator;
    let mut values = BTreeMap::new();
    while let Some(option) = iterator.next() {
        if !option.starts_with("--") {
            return Err(format!("unexpected positional argument {option}"));
        }
        let value = iterator
            .next()
            .ok_or_else(|| format!("{option} requires a value"))?;
        if values.insert(option.clone(), value).is_some() {
            return Err(format!("{option} was supplied more than once"));
        }
    }
    Ok(values)
}

fn take(
    values: &mut BTreeMap<String, String>,
    option: &str,
) -> StreamResult<String> {
    values
        .remove(option)
        .ok_or_else(|| format!("{option} is required"))
}

fn parse_common(values: &mut BTreeMap<String, String>) -> StreamResult<Common> {
    let path = PathBuf::from(take(values, "--path")?);
    let offset = values
        .remove("--offset")
        .map(|value| canonical_u64(&value, "--offset"))
        .transpose()?
        .unwrap_or(0);
    let region_bytes = canonical_u64(&take(values, "--size")?, "--size")?;
    let chunk_bytes =
        canonical_u64(&take(values, "--chunk-size")?, "--chunk-size")?;
    let slots =
        canonical_u64(&take(values, "--ring-capacity")?, "--ring-capacity")?;
    let minimum_slots = canonical_u64(
        &take(values, "--pool-min-chunks")?,
        "--pool-min-chunks",
    )?;
    let timeout_ms =
        canonical_u64(&take(values, "--timeout-ms")?, "--timeout-ms")?;
    let fold = Fold::parse(&take(values, "--fold")?)?;
    let common = Common {
        path,
        offset,
        region_bytes,
        chunk_bytes,
        slots,
        minimum_slots,
        timeout: Duration::from_millis(timeout_ms),
        fold,
    };
    derive_layout(&common)?;
    Ok(common)
}

pub fn parse_producer(
    iterator: impl Iterator<Item = String>,
) -> StreamResult<ProducerArgs> {
    let mut values = arguments(iterator)?;
    let input = PathBuf::from(take(&mut values, "--input")?);
    let capability =
        canonical_u64(&take(&mut values, "--capability")?, "--capability")?;
    let common = parse_common(&mut values)?;
    if let Some(option) = values.keys().next() {
        return Err(format!("unknown option {option}"));
    }
    if capability == 0 {
        return Err("--capability must be nonzero".to_owned());
    }
    Ok(ProducerArgs {
        common,
        input,
        capability,
    })
}

pub fn parse_consumer(
    iterator: impl Iterator<Item = String>,
    guest_required: bool,
) -> StreamResult<ConsumerArgs> {
    let mut values = arguments(iterator)?;
    let capability =
        canonical_u64(&take(&mut values, "--capability")?, "--capability")?;
    let guest = values.remove("--guest").map(PathBuf::from);
    if guest_required && guest.is_none() {
        return Err("--guest is required".to_owned());
    }
    if !guest_required && guest.is_some() {
        return Err("--guest is valid only for guest-consume".to_owned());
    }
    let common = parse_common(&mut values)?;
    if let Some(option) = values.keys().next() {
        return Err(format!("unknown option {option}"));
    }
    if capability == 0 {
        return Err("--capability must be nonzero".to_owned());
    }
    Ok(ConsumerArgs {
        common,
        capability,
        guest,
    })
}

pub fn scalar(args: &ConsumerArgs) -> [u64; 8] {
    [
        args.capability,
        args.common.offset,
        args.common.region_bytes,
        args.common.chunk_bytes,
        args.common.slots,
        args.common.minimum_slots,
        u64::try_from(args.common.timeout.as_millis()).unwrap(),
        args.common.fold.wire(),
    ]
}

use std::mem::{align_of, size_of};

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::c_char;
    use std::io::{Seek, SeekFrom, Write};
    use std::os::fd::{FromRawFd, RawFd};

    fn memfd(name: *const c_char) -> File {
        let fd = unsafe { ::libc::memfd_create(name, ::libc::MFD_CLOEXEC) };
        assert!(
            fd >= 0,
            "memfd_create: {}",
            ::std::io::Error::last_os_error()
        );
        unsafe { File::from_raw_fd(fd) }
    }

    fn fd_path(fd: RawFd) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{fd}"))
    }

    fn run_stream(fold: Fold, slots: u64, chunk: u64, length: usize) {
        let region = memfd(c"epipe-region".as_ptr());
        region.set_len(1 << 20).unwrap();
        let mut input = memfd(c"epipe-input".as_ptr());
        let payload = (0..length)
            .map(|index| (index.wrapping_mul(131) as u8) ^ 0xa5)
            .collect::<Vec<_>>();
        input.write_all(&payload).unwrap();
        input.seek(SeekFrom::Start(0)).unwrap();
        let common = Common {
            path: fd_path(region.as_raw_fd()),
            offset: 0,
            region_bytes: 1 << 20,
            chunk_bytes: chunk,
            slots,
            minimum_slots: 1,
            timeout: Duration::from_secs(2),
            fold,
        };
        let producer = ProducerArgs {
            common: common.clone(),
            input: fd_path(input.as_raw_fd()),
            capability: u64::MAX,
        };
        let consumer = ConsumerArgs {
            common,
            capability: u64::MAX,
            guest: None,
        };
        let (produced, consumed) = thread::scope(|scope| {
            let consumer = scope.spawn(|| consume(&consumer).unwrap());
            let produced = produce(&producer).unwrap();
            (produced, consumer.join().unwrap())
        });
        assert_eq!(produced.bytes, length as u64);
        assert_eq!(produced.bytes, consumed.bytes);
        assert_eq!(produced.fold, consumed.fold);
        assert_eq!(produced.run_tag, consumed.run_tag);
        assert_ne!(produced.mapping_base, consumed.mapping_base);
    }

    fn make_common(region: &File, fold: Fold) -> Common {
        Common {
            path: fd_path(region.as_raw_fd()),
            offset: 0,
            region_bytes: 1 << 20,
            chunk_bytes: 257,
            slots: 3,
            minimum_slots: 2,
            timeout: Duration::from_secs(2),
            fold,
        }
    }

    #[test]
    fn non_power_of_two_wrap_and_partial_chunk() {
        run_stream(Fold::Fnv, 3, 1009, 3 * 1009 * 5 + 37);
        run_stream(Fold::Crc32c, 17, 333, 17 * 333 * 5 + 19);
    }

    #[test]
    fn capacities_one_and_two_reuse_safely() {
        run_stream(Fold::Fnv, 1, 257, 257 * 9 + 3);
        run_stream(Fold::Crc32c, 2, 511, 511 * 11 + 7);
    }

    #[test]
    fn checked_layout_rejects_invalid_geometry() {
        let base = Common {
            path: "/unused".into(),
            offset: 0,
            region_bytes: 4096,
            chunk_bytes: 1000,
            slots: 3,
            minimum_slots: 1,
            timeout: Duration::from_secs(1),
            fold: Fold::Fnv,
        };
        assert!(derive_layout(&base).is_ok());
        let mut invalid = base.clone();
        invalid.slots = 0;
        assert!(derive_layout(&invalid).is_err());
        invalid = base.clone();
        invalid.minimum_slots = 4;
        assert!(derive_layout(&invalid).is_err());
        invalid = base;
        invalid.region_bytes = 128;
        assert!(derive_layout(&invalid).is_err());
    }

    #[test]
    fn folds_match_independent_known_vectors() {
        let bytes = b"123456789";
        assert_eq!(
            Fold::Fnv.update(Fold::Fnv.initial(), bytes),
            0x06d5_5739_23c6_cdfc
        );
        assert_eq!(
            Fold::Crc32c.update(Fold::Crc32c.initial(), bytes),
            0x1cf9_6d7c
        );
    }

    #[test]
    fn affine_lifecycle_rejects_reuse_and_second_consumer() {
        let region = memfd(c"epipe-lifecycle".as_ptr());
        region.set_len(1 << 20).unwrap();
        let mut input = memfd(c"epipe-lifecycle-input".as_ptr());
        input.write_all(b"one affine stream").unwrap();
        input.seek(SeekFrom::Start(0)).unwrap();
        let common = make_common(&region, Fold::Fnv);
        let producer = ProducerArgs {
            common: common.clone(),
            input: fd_path(input.as_raw_fd()),
            capability: 0x8000_0000_0000_0042,
        };
        let consumer = ConsumerArgs {
            common,
            capability: producer.capability,
            guest: None,
        };
        thread::scope(|scope| {
            let consumer_thread = scope.spawn(|| consume(&consumer).unwrap());
            let produced = produce(&producer).unwrap();
            let consumed = consumer_thread.join().unwrap();
            assert_eq!(produced.fold, consumed.fold);
        });
        assert!(produce(&producer).unwrap_err().contains("not fresh"));
        assert!(consume(&consumer).unwrap_err().contains("already claimed"));
    }

    #[test]
    fn wrong_capability_cannot_claim_the_stream() {
        let region = memfd(c"epipe-capability".as_ptr());
        region.set_len(1 << 20).unwrap();
        let mut input = memfd(c"epipe-capability-input".as_ptr());
        input.write_all(b"capability-bound bytes").unwrap();
        input.seek(SeekFrom::Start(0)).unwrap();
        let common = make_common(&region, Fold::Crc32c);
        let producer = ProducerArgs {
            common: common.clone(),
            input: fd_path(input.as_raw_fd()),
            capability: u64::MAX - 6,
        };
        let correct = ConsumerArgs {
            common: common.clone(),
            capability: producer.capability,
            guest: None,
        };
        let wrong = ConsumerArgs {
            common,
            capability: producer.capability - 1,
            guest: None,
        };
        thread::scope(|scope| {
            let producer_thread = scope.spawn(|| produce(&producer).unwrap());
            assert!(
                consume(&wrong)
                    .unwrap_err()
                    .contains("capability/run-tag mismatch")
            );
            let consumed = consume(&correct).unwrap();
            let produced = producer_thread.join().unwrap();
            assert_eq!(produced.fold, consumed.fold);
        });
    }

    #[test]
    fn timeout_truncation_and_alignment_fail_closed() {
        let region = memfd(c"epipe-invalid-backing".as_ptr());
        region.set_len(4096).unwrap();
        let mut common = Common {
            path: fd_path(region.as_raw_fd()),
            offset: 0,
            region_bytes: 8192,
            chunk_bytes: 257,
            slots: 3,
            minimum_slots: 1,
            timeout: Duration::from_millis(2),
            fold: Fold::Fnv,
        };
        let consumer = ConsumerArgs {
            common: common.clone(),
            capability: 9,
            guest: None,
        };
        assert!(consume(&consumer).unwrap_err().contains("truncated"));
        common.region_bytes = 4096;
        let consumer = ConsumerArgs {
            common: common.clone(),
            capability: 9,
            guest: None,
        };
        assert!(consume(&consumer).unwrap_err().contains("timed out"));
        common.offset = 1;
        common.region_bytes = 4095;
        let consumer = ConsumerArgs {
            common,
            capability: 9,
            guest: None,
        };
        assert!(consume(&consumer).unwrap_err().contains("aligned"));
    }

    fn seed_corrupt_terminal(
        common: &Common,
        capability: u64,
        ordinal: u64,
        final_fold_delta: u64,
    ) {
        let layout = derive_layout(common).unwrap();
        let mapping = Mapping::open(common).unwrap();
        let header = mapping.header();
        let payload = b"corruption oracle";
        unsafe {
            (*header)
                .terminal
                .compare_exchange(
                    TERMINAL_UNINITIALIZED,
                    TERMINAL_INITIALIZING,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .unwrap();
            (*header).published.store(1, Ordering::Relaxed);
            (*header)
                .retired
                .store(RETIRED_UNCLAIMED, Ordering::Relaxed);
            ptr::write(ptr::addr_of_mut!((*header).version), VERSION);
            ptr::write(ptr::addr_of_mut!((*header).run_tag), capability);
            ptr::write(
                ptr::addr_of_mut!((*header).region_bytes),
                common.region_bytes,
            );
            ptr::write(
                ptr::addr_of_mut!((*header).chunk_bytes),
                common.chunk_bytes,
            );
            ptr::write(ptr::addr_of_mut!((*header).slots), common.slots);
            ptr::write(
                ptr::addr_of_mut!((*header).minimum_slots),
                common.minimum_slots,
            );
            ptr::write(
                ptr::addr_of_mut!((*header).descriptor_offset),
                u64::try_from(layout.descriptor_offset).unwrap(),
            );
            ptr::write(
                ptr::addr_of_mut!((*header).payload_offset),
                u64::try_from(layout.payload_offset).unwrap(),
            );
            ptr::write(
                ptr::addr_of_mut!((*header).fold_kind),
                common.fold.wire(),
            );
            ptr::copy_nonoverlapping(
                payload.as_ptr(),
                mapping.payload(layout, 0, common.chunk_bytes as usize),
                payload.len(),
            );
            ptr::write(
                mapping.descriptor(layout, 0),
                Descriptor {
                    ordinal,
                    length: payload.len() as u64,
                },
            );
            let fold = common.fold.update(common.fold.initial(), payload);
            ptr::write(
                ptr::addr_of_mut!((*header).final_bytes),
                payload.len() as u64,
            );
            ptr::write(
                ptr::addr_of_mut!((*header).final_fold),
                fold ^ final_fold_delta,
            );
            (*header)
                .terminal
                .store(TERMINAL_SUCCESS, Ordering::Release);
        }
    }

    #[test]
    fn ordinal_and_terminal_corruption_fail_closed() {
        for (ordinal, fold_delta, expected) in [
            (7, 0, "descriptor ordinal mismatch"),
            (0, 1, "terminal mismatch"),
        ] {
            let region = memfd(c"epipe-corrupt".as_ptr());
            region.set_len(1 << 20).unwrap();
            let common = make_common(&region, Fold::Fnv);
            let capability = 0xf000_0000_0000_0042;
            seed_corrupt_terminal(&common, capability, ordinal, fold_delta);
            let consumer = ConsumerArgs {
                common,
                capability,
                guest: None,
            };
            assert!(consume(&consumer).unwrap_err().contains(expected));
        }
    }
}
