//! Where the bytes a guest reads come from, and file mappings in place of
//! copies for the bytes of stored objects.
//!
//! Every guest `pread` names a descriptor. Its path, resolved once per
//! descriptor and dropped at its close, is an object of the attached
//! wasm-direct-fs root ([`Origin::Object`]), a table row of that root, or any
//! other host file ([`Origin::Host`]); before a root attaches, every file is a
//! host file. Each class keeps a tally of reads and
//! bytes, which [`report`] publishes as a `telemetry/` row file of the root.
//!
//! An object is immutable under its key, so a read of one into fresh guest
//! pages serves their whole host pages as a private file mapping of the
//! object (page cache in place of a copy; a guest write copies its page) and
//! reads only the partial pages at both ends; the read completes inside the
//! host call. A read into pages the guest touched already (a buffer it
//! reuses) copies as before. Each object read is kept as a span for
//! [`super::reback`].

use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use std::{
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use wasm_direct_core::primitive::{
    Primitive, ShortPrimitive, SignedPrimitive, SplitPrimitive, U64Primitive,
    UnsignedPrimitive,
};

/// The file a descriptor reads.
#[derive(Clone, Debug)]
pub(crate) enum Origin {
    /// An object of the attached root, by key.
    Object { key: String },
    /// Any other host file, by path.
    Host { path: std::path::PathBuf },
}

/// What a descriptor reads.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    /// An object of the attached root.
    Object,
    /// A table row of the attached root.
    Row,
    /// Any other host file.
    Host,
}

/// One resolved descriptor.
#[derive(Clone, Debug)]
pub(crate) struct Source {
    pub(crate) class: Class,
    /// The file at offset zero; `None` for a table row.
    pub(crate) origin: Option<Origin>,
    /// The file size when the descriptor was resolved.
    pub(crate) size: u64,
}

/// Descriptors by number, resolved at their first read.
static SOURCES: Mutex<BTreeMap<i32, Option<Source>>> =
    Mutex::new(BTreeMap::new());

/// One object read: `length` bytes of `key` from `offset`.
#[derive(Clone, Debug)]
pub(crate) struct Span {
    pub(crate) key: String,
    pub(crate) offset: u64,
    pub(crate) length: u64,
}

/// What one guest memory read since it last settled: its object reads, the
/// guest ranges host operations this side left to the host still write,
/// its anonymous resident bytes at the last re-backing pass, and whether its
/// huge pages stand off for the load.
#[derive(Default)]
pub(crate) struct Loading {
    pub(crate) spans: Vec<Span>,
    pub(crate) pending: Vec<(u64, u64)>,
    pub(crate) passed: u64,
    pub(crate) huge_off: bool,
    /// Whether the host stalled on memory when the load began.
    pub(crate) pressed: bool,
}

/// Loading guest memories by base, kept until each settles.
static LOADING: Mutex<BTreeMap<usize, Loading>> = Mutex::new(BTreeMap::new());

/// How many guest memories [`LOADING`] holds, read ahead of its lock: a host
/// call and a settle on a memory that loads zero objects take zero locks.
static LOADING_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Advises a guest memory's huge pages: off while it reads objects into a
/// host that stalls on memory or whose free huge blocks fall short of a load
/// step (its copies take object pages at the settle, so their faults take
/// base pages and skip huge-page compaction); on again at the settle.
pub(crate) fn advise_huge_pages(base: *mut u8, len: usize, on: bool) {
    // SAFETY: advice over this guest's own reservation; every byte stands.
    unsafe {
        libc::madvise(
            base.cast(),
            len,
            if on {
                libc::MADV_HUGEPAGE
            } else {
                libc::MADV_NOHUGEPAGE
            },
        )
    };
}

/// Reads and bytes by class, and the bytes served by mappings, since the
/// last report.
#[derive(Default)]
pub(crate) struct Tally {
    pub(crate) reads: [u64; 3],
    pub(crate) bytes: [u64; 3],
    pub(crate) mapped: u64,
    pub(crate) rebacked: u64,
    pub(crate) load_micros: u64,
    pub(crate) settle_micros: u64,
    pub(crate) hosts: BTreeMap<String, u64>,
    /// The first object read and the end of the last one.
    pub(crate) window: Option<(Instant, Instant)>,
}

static TALLY: Mutex<Option<Tally>> = Mutex::new(None);

pub(crate) fn tally(update: impl FnOnce(&mut Tally)) {
    if let Ok(mut held) = TALLY.lock() {
        update(held.get_or_insert_with(Tally::default));
    }
}

fn page() -> u64 {
    // SAFETY: `sysconf` reads a process constant.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    u64::try_from(size)
        .ok()
        .filter(|size| size.is_power_of_two())
        .unwrap_or(4096)
}

/// Resolves descriptor `fd`: its path through `/proc/self/fd` and its size.
fn resolve(fd: i32) -> Option<Source> {
    let path = std::fs::read_link(format!("/proc/self/fd/{fd}")).ok()?;
    let text = path.to_str()?;
    let size = std::fs::metadata(&path)
        .ok()
        .map_or(0, |metadata| metadata.len());
    let (class, origin) = match wasm_direct_fs::store::attached()
        .map(|store| store.filesystem())
    {
        Some(fs) => match fs.object_key(text) {
            Some(key) => (
                Class::Object,
                Some(Origin::Object {
                    key: String::from(key),
                }),
            ),
            None if fs.is_row(text) => (Class::Row, None),
            None => (Class::Host, Some(Origin::Host { path: path.clone() })),
        },
        None => (Class::Host, Some(Origin::Host { path: path.clone() })),
    };
    Some(Source {
        class,
        origin,
        size,
    })
}

/// The source descriptor `fd` reads.
pub(crate) fn source(fd: i32) -> Option<Source> {
    let mut sources = SOURCES.lock().ok()?;
    sources.entry(fd).or_insert_with(|| resolve(fd)).clone()
}

/// Forgets descriptor `fd` at its close: the number names another file at
/// its next open.
pub(crate) fn forget(fd: i32) {
    if let Ok(mut sources) = SOURCES.lock() {
        sources.remove(&fd);
    }
}

/// Takes what the guest memory at `base` read since it last settled.
pub(crate) fn take_loading(base: usize) -> Option<Loading> {
    LOADING.lock().ok().and_then(|mut loading| {
        let taken = loading.remove(&base);
        if taken.is_some() {
            LOADING_COUNT.fetch_sub(1, Ordering::Release);
        }
        taken
    })
}

/// Whether the guest memory at `base` read objects since it last settled.
pub(crate) fn is_loading(base: usize) -> bool {
    LOADING_COUNT.load(Ordering::Acquire) != 0
        && LOADING
            .lock()
            .is_ok_and(|loading| loading.contains_key(&base))
}

/// The anonymous resident bytes of this process.
fn anonymous() -> u64 {
    let Ok(text) = std::fs::read_to_string("/proc/self/statm") else {
        return 0;
    };
    let mut fields = text
        .split_whitespace()
        .skip(1)
        .map(|field| field.parse::<u64>().unwrap_or(0));
    let (resident, shared) =
        (fields.next().unwrap_or(0), fields.next().unwrap_or(0));
    resident.saturating_sub(shared) * page()
}

/// The memory this host makes available (`MemAvailable`).
fn available() -> u64 {
    let Ok(text) = std::fs::read_to_string("/proc/meminfo") else {
        return 0;
    };
    text.lines()
        .find_map(|line| line.strip_prefix("MemAvailable:"))
        .and_then(|rest| {
            rest.trim()
                .trim_end_matches("kB")
                .trim()
                .parse::<u64>()
                .ok()
        })
        .map_or(0, |kilobytes| kilobytes * 1024)
}

/// Whether this host stalled on memory over the last minutes: the `some`
/// share of `/proc/pressure/memory` over 300 seconds.
fn pressed() -> bool {
    std::fs::read_to_string("/proc/pressure/memory")
        .ok()
        .and_then(|text| {
            let line = text.lines().find(|line| line.starts_with("some"))?;
            line.split_whitespace()
                .find_map(|field| field.strip_prefix("avg300="))?
                .parse::<f64>()
                .ok()
        })
        .is_some_and(|share| share > 0.0)
}

/// The anonymous growth that starts a re-backing pass while a guest memory
/// loads: on a host that stalls on memory, one thirty-second of its memory,
/// so the copies give their pages back as they land; on any other host, a
/// quarter of the memory it makes available, so the passes come closer
/// together as the host fills.
fn pass_step(pressed: bool) -> u64 {
    if pressed {
        // SAFETY: `sysconf` reads a process constant.
        let pages = unsafe { libc::sysconf(libc::_SC_PHYS_PAGES) };
        u64::try_from(pages).unwrap_or(0) * page() / 32
    } else {
        available() / 4
    }
}

/// The free bytes the page allocator holds in blocks of a huge page and
/// more: what huge-page faults take without compaction.
fn huge_free() -> u64 {
    let huge = std::fs::read_to_string(
        "/sys/kernel/mm/transparent_hugepage/hpage_pmd_size",
    )
    .ok()
    .and_then(|text| text.trim().parse::<u64>().ok())
    .unwrap_or(2 << 20);
    let order = (huge / page()).trailing_zeros().to_usize();
    let Ok(text) = std::fs::read_to_string("/proc/buddyinfo") else {
        return 0;
    };
    text.lines()
        .map(|line| {
            let counts = line
                .split_once("zone")
                .map_or("", |(_, rest)| rest)
                .split_whitespace()
                .skip(1);
            counts
                .enumerate()
                .filter(|&(at, _)| at >= order)
                .map(|(at, count)| {
                    count.parse::<u64>().unwrap_or(0) * (page() << at)
                })
                .sum::<u64>()
        })
        .sum()
}

/// Notes one guest host call and serves it when it is an object read this
/// side completes: answers the work identity for the guest's result slot.
pub(crate) fn host_call(
    id: polyasm_format::syscall::Id,
    args: &[u64],
    memory: *mut u8,
    memory_bytes: usize,
) -> Option<u64> {
    use polyasm_format::syscall::Id;
    let served = match id {
        Id::PipeClose => {
            if let Some(&fd) = args.get(1) {
                forget(fd.low_half().to_signed());
            }
            None
        }
        Id::PipePreadRaw => pread(args, memory, memory_bytes),
        _ => None,
    };
    // While a guest memory loads, the ranges a host operation still writes
    // after this call returns stay out of every re-backing pass; an
    // operation whose arguments leave its ranges open keeps the whole memory
    // out until the settle.
    if served.is_none()
        && LOADING_COUNT.load(Ordering::Acquire) != 0
        && let Ok(mut loading) = LOADING.lock()
        && let Some(held) = loading.get_mut(&memory.addr())
    {
        match super::host_call_ranges(id, args) {
            Some(ranges) => held.pending.extend(
                ranges.into_iter().filter(|&(_, bytes)| bytes != 0).map(
                    |(offset, bytes)| (offset, offset.saturating_add(bytes)),
                ),
            ),
            None => held.pending.push((0, memory_bytes.to_u64())),
        }
    }
    served
}

fn pread(args: &[u64], memory: *mut u8, memory_bytes: usize) -> Option<u64> {
    let (&ret, &fd, &offset, &guest, &count) = (
        args.first()?,
        args.get(1)?,
        args.get(2)?,
        args.get(3)?,
        args.get(4)?,
    );
    let fd = fd.low_half().to_signed();
    let source = source(fd)?;
    let index = match source.class {
        Class::Object => 0,
        Class::Row => 1,
        Class::Host => 2,
    };
    let offset = offset.to_signed();
    let length = if offset >= 0 {
        count.min(source.size.saturating_sub(offset.to_unsigned()))
    } else {
        count
    };
    tally(|tally| {
        tally.reads[index] += 1;
        tally.bytes[index] += length;
        if let (Class::Host, Some(Origin::Host { path, .. })) =
            (source.class, &source.origin)
        {
            *tally.hosts.entry(path.display().to_string()).or_default() +=
                length;
        }
    });
    if source.class != Class::Object || offset < 0 || length == 0 {
        return None;
    }
    let Some(Origin::Object { key, .. }) = &source.origin else {
        return None;
    };
    let pass = {
        let Ok(mut loading) = LOADING.lock() else {
            return None;
        };
        let held = loading.entry(memory.addr()).or_insert_with(|| {
            LOADING_COUNT.fetch_add(1, Ordering::Release);
            let pressed = pressed();
            let huge_off = pressed || huge_free() < pass_step(pressed);
            if huge_off {
                advise_huge_pages(memory, memory_bytes, false);
            }
            Loading {
                passed: anonymous(),
                huge_off,
                pressed,
                ..Loading::default()
            }
        });
        held.spans.push(Span {
            key: key.clone(),
            offset: offset.to_unsigned(),
            length,
        });
        // The first read of an object starts a pass once the anonymous bytes
        // grew a step since the last one: the guest copies it read before
        // take their object pages while it loads.
        (offset == 0 && anonymous() >= held.passed + pass_step(held.pressed))
            .then(|| (held.spans.clone(), held.pending.clone()))
    };
    if let Some((spans, pending)) = pass {
        super::reback::pass(memory, memory_bytes, spans, &pending);
        if let Ok(mut loading) = LOADING.lock()
            && let Some(held) = loading.get_mut(&memory.addr())
        {
            held.passed = anonymous();
        }
    }
    let began = Instant::now();
    let served = map_read(
        fd,
        offset.to_unsigned(),
        length,
        ret,
        guest,
        memory,
        memory_bytes,
    );
    tally(|tally| {
        let first = tally.window.map_or(began, |(first, _)| first);
        tally.window = Some((first, Instant::now()));
    });
    served
}

/// Serves `length` bytes of descriptor `fd` from `offset` at guest offset
/// `guest`: whole host pages as a private file mapping, the partial pages at
/// both ends by `pread`. Answers `None`, with guest memory as it stands, for
/// a destination of fewer than sixteen whole pages congruent with the file
/// offset or of pages the guest touched already.
fn map_read(
    fd: i32,
    offset: u64,
    length: u64,
    ret: u64,
    guest: u64,
    memory: *mut u8,
    memory_bytes: usize,
) -> Option<u64> {
    if super::devices_active() {
        return None;
    }
    let page = page();
    let end = guest.checked_add(length)?;
    if end > memory_bytes.to_u64()
        || ret.checked_add(16)? > memory_bytes.to_u64()
    {
        return None;
    }
    let base = memory.expose_provenance().to_u64();
    let start = base + guest;
    if start % page != offset % page {
        return None;
    }
    let began = Instant::now();
    let first = start.next_multiple_of(page);
    let last = (base + end) & !(page - 1);
    if last <= first || last - first < 16 * page {
        return None;
    }
    // A destination the guest touched already is a buffer it reuses: a copy
    // into its present pages costs less than a mapping its next write would
    // copy again. Fresh pages take the mapping.
    let mut present = vec![0u8; ((last - first) / page).to_usize_or_max()];
    let window = core::ptr::with_exposed_provenance_mut::<libc::c_void>(
        first.to_usize_or_max(),
    );
    let span = (last - first).to_usize_or_max();
    let position = libc::off_t::try_from(offset + (first - start)).ok()?;
    // SAFETY: the vector holds one byte per page of the range.
    let answered = unsafe { libc::mincore(window, span, present.as_mut_ptr()) };
    if answered != 0 || present.iter().any(|&byte| byte & 1 != 0) {
        return None;
    }
    // SAFETY: `[first, last)` lies inside this guest's committed window, which
    // the guest asked to receive these bytes; the object stays immutable
    // under its key, so a private mapping of it holds exactly them.
    let mapped = unsafe {
        libc::mmap(
            window,
            span,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_FIXED,
            fd,
            position,
        )
    };
    if mapped.addr().to_u64() != first {
        return None;
    }
    // Page tables for reading: a population for writing would copy every
    // page of a private mapping.
    // SAFETY: the mapping just made.
    unsafe { libc::madvise(window, span, libc::MADV_POPULATE_READ) };
    let head = read_exact(fd, start, first - start, offset);
    let tail = read_exact(fd, last, base + end - last, offset + (last - start));
    let answer = head.and(tail);
    // SAFETY: the guest's result slot for this call, inside its window.
    let slot = unsafe {
        &*memory
            .add(ret.to_usize_or_max())
            .cast::<wasm_direct_core::edma::result::Return<u64>>()
    };
    match answer {
        Ok(()) => slot.write(Ok::<u64, wasm_direct_core::error::Error>(length)),
        Err(kind) => slot.write_err(kind),
    }
    tally(|tally| {
        tally.mapped += last - first;
        tally.load_micros +=
            u64::try_from(began.elapsed().as_micros()).unwrap_or(u64::MAX);
    });
    Some(u64::from(
        wasm_direct_core::runtime::WorkId::NIL
            .into_inner()
            .cast_unsigned(),
    ))
}

/// Reads `length` bytes of `fd` from `offset` into host address `at`.
fn read_exact(
    fd: i32,
    at: u64,
    length: u64,
    offset: u64,
) -> Result<(), wasm_direct_core::error::ErrorKind> {
    let mut done = 0u64;
    while done < length {
        let Ok(position) = libc::off_t::try_from(offset + done) else {
            return Err(wasm_direct_core::error::ErrorKind::InvalidInput);
        };
        // SAFETY: `[at, at + length)` lies inside the guest's window.
        let read = unsafe {
            libc::pread(
                fd,
                core::ptr::with_exposed_provenance_mut(
                    (at + done).to_usize_or_max(),
                ),
                (length - done).to_usize_or_max(),
                position,
            )
        };
        let Some(read) = usize::try_from(read).ok().filter(|&read| read > 0)
        else {
            return Err(wasm_direct_core::error::ErrorKind::UnexpectedEof);
        };
        done += read.to_u64();
    }
    Ok(())
}

/// Publishes the tally since the last report as one `telemetry/reads` row
/// file of the attached root, with `module` naming the guest: one row per
/// read class, per host path read, and for the mapped and re-backed bytes.
pub(crate) fn report(module: &str) {
    let Some(store) = wasm_direct_fs::store::attached() else {
        return;
    };
    let Some(tally) = TALLY.lock().ok().and_then(|mut held| held.take()) else {
        return;
    };
    let mut rows: Vec<(String, String, u64, u64, u64)> =
        ["object", "row", "host"]
            .iter()
            .enumerate()
            .map(|(index, class)| {
                (
                    format!("read-{class}"),
                    String::new(),
                    tally.reads[index],
                    tally.bytes[index],
                    0,
                )
            })
            .collect();
    rows.extend(tally.hosts.iter().map(|(path, bytes)| {
        (String::from("host-path"), path.clone(), 0, *bytes, 0)
    }));
    rows.push((
        String::from("mapped"),
        String::new(),
        0,
        tally.mapped,
        tally.load_micros,
    ));
    let window = tally.window.map_or(0, |(first, last)| {
        u64::try_from(last.duration_since(first).as_micros())
            .unwrap_or(u64::MAX)
    });
    rows.push((
        String::from("object-window"),
        String::new(),
        tally.reads[0],
        tally.bytes[0],
        window,
    ));
    ::wasm_direct_core::tracing::info!(
        "Polytime reads of {module}: objects {} B in {} reads over {:.2} s ({} \
         B mapped in {:.2} s), rows {} B, host paths {} B, re-backed {} B in \
         {:.2} s",
        tally.bytes[0],
        tally.reads[0],
        Duration::from_micros(window).as_secs_f64(),
        tally.mapped,
        Duration::from_micros(tally.load_micros).as_secs_f64(),
        tally.bytes[1],
        tally.bytes[2],
        tally.rebacked,
        Duration::from_micros(tally.settle_micros).as_secs_f64()
    );
    rows.push((
        String::from("rebacked"),
        String::new(),
        0,
        tally.rebacked,
        tally.settle_micros,
    ));
    let integer = |values: Vec<u64>| {
        wasm_direct_fs::Values::Integer(
            values
                .into_iter()
                .map(UnsignedPrimitive::to_signed)
                .collect(),
        )
    };
    let columns = vec![
        (
            String::from("module"),
            wasm_direct_fs::Values::Text(vec![
                String::from(module);
                rows.len()
            ]),
        ),
        (
            String::from("kind"),
            wasm_direct_fs::Values::Text(
                rows.iter().map(|row| row.0.clone()).collect(),
            ),
        ),
        (
            String::from("name"),
            wasm_direct_fs::Values::Text(
                rows.iter().map(|row| row.1.clone()).collect(),
            ),
        ),
        (
            String::from("count"),
            integer(rows.iter().map(|row| row.2).collect()),
        ),
        (
            String::from("bytes"),
            integer(rows.iter().map(|row| row.3).collect()),
        ),
        (
            String::from("micros"),
            integer(rows.iter().map(|row| row.4).collect()),
        ),
    ];
    if let Err(error) = store.publish_rows("telemetry/reads", columns) {
        ::wasm_direct_core::tracing::warn!("Polytime telemetry: {error}");
    }
}
