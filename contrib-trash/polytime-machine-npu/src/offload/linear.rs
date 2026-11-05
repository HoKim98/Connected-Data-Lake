//! Linear-class offload: hinted callees whose closures run over the whole
//! guest linear block of a 32-bit image at the addresses the CPU uses
//! (`crate::compiler::linear`).
//!
//! - Start: [`open`] binds every call site and starts the deployment at once,
//!   since the lowering reads the image alone: one compile (cached by the
//!   image's sha256, the heap end and the lowering options), a device (the RNGD
//!   PE), the text, the page log and the launcher. Until it serves, every call
//!   runs its CPU body; a lane built with `--polytime-npu-wait`
//!   (`POLYTIME_NPU_WAIT=1`) holds each call until the deployment serves.
//! - Coherence: the device block mirrors the guest memory. The first call
//!   uploads every present page; each later call uploads the page runs any
//!   write reached since (userfaultfd write protection, `WriteWatch`). The body
//!   logs every granule it writes; after it returns those granules come back at
//!   once, minus the span below the caller's guest stack pointer (frames the
//!   call left dead), and pages a host operation of the current work names
//!   merge byte by byte with what the host wrote meanwhile. Every written byte
//!   reaches the host by the end of its call.
//! - Admission: the first call of each callee runs on the device, and the
//!   PolyASM interpreter ([`program::LinearReference`]) runs the same call over
//!   a copy of the pre-call guest memory. Equal bytes on every byte either side
//!   wrote (outside the dead span) and an equal answer admit the callee, and
//!   the device result answers the call; else the callee keeps its CPU body and
//!   the device block returns to the host bytes.
//! - A call whose body reaches a trap or a host service answers the CPU body:
//!   the granules it wrote return to their host bytes first, so every call
//!   stays atomic.

use alloc::{boxed::Box, format, string::String, vec, vec::Vec};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc, Condvar, Mutex, Weak,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
};

use crate::{
    compiler::{
        linear::{self as program, LinearProgram, LinearReference, word},
        native_scan::q6,
    },
    runtime::{efficiency, linear::LinearResident, write_watch::WriteWatch},
};
use polylogy_graph::{
    model::{from_f64, to_f64},
    placement::{Choice, DeviceCall, Pending, PerCall, Reuse},
};
use std::time::Duration;
use wasm_direct_core::primitive::{Primitive, U64Primitive};

use crate::consts::offload::linear::{
    ARGUMENTS, CPU_ONLY, DEPLOYING, FAULT_PROBE_PAGES, GRANULE, GUEST_BLOCK,
    GUEST_MASK, LOCAL_BYTES, LOCAL_GAP, OBJECT_LIMIT, PAGE, PAGEMAP_BATCH,
    REGISTER_FILE_LIMIT, SERVING, UPLOAD_ENTRIES,
};
use polytime_machine_host::library::OffloadBinding;

/// Offsets of one device region.
#[derive(Copy, Clone, Debug)]
struct Layout {
    log: u64,
    local: u64,
    text: u64,
    list: u64,
    call: u64,
    uploads: u64,
    total: u64,
}

impl Layout {
    fn new(text_bytes: u64) -> Self {
        let local = GUEST_BLOCK + LOCAL_GAP;
        let log = local + LOCAL_BYTES;
        let text = (log + program::PAGE_LOG_BYTES).next_multiple_of(GRANULE);
        let list = (text + text_bytes).next_multiple_of(GRANULE);
        let call = list + 4 * program::PAGE_LOG_BYTES;
        let uploads = call + PAGE;
        let total = (uploads + 16 * UPLOAD_ENTRIES).next_multiple_of(2 << 20);
        Self {
            log,
            local,
            text,
            list,
            call,
            uploads,
            total,
        }
    }
}

/// The PE a linear deployment runs on: the own driver's device or the
/// emulated PE.
pub(crate) trait LinearDevice: Send {
    fn name(&self) -> &'static str;
    /// PE virtual address of region byte 0 through the write-back alias.
    fn alias(&self) -> u64;
    /// PE virtual address of region byte 0 through the identity Device map:
    /// a read there reaches HBM past the PE caches.
    fn direct(&self) -> u64;
    /// Host uploads reach HBM past the PE caches: the launcher discards them.
    fn cached(&self) -> bool;
    fn upload(&mut self, offset: u64, bytes: &[u8]) -> Result<(), String>;
    fn download(&mut self, offset: u64, out: &mut [u8]) -> Result<(), String>;
    /// Zeros over `[offset, offset + bytes)`.
    fn zero(&mut self, offset: u64, bytes: u64) -> Result<(), String> {
        let zeros = vec![0_u8; (32 << 20).min(bytes.to_usize_or_max())];
        let mut done = 0;
        while done < bytes {
            let amount =
                (bytes - done).min(zeros.len().to_u64()).to_usize_or_max();
            self.upload(offset + done, &zeros[..amount])?;
            done += amount.to_u64();
        }
        Ok(())
    }
    /// `(host, region offset, bytes)` runs to the device.
    ///
    /// # Safety
    /// Every source stays readable through the call.
    unsafe fn upload_runs(
        &mut self,
        runs: &[(*const u8, u64, u64)],
    ) -> Result<(), String> {
        for &(host, offset, bytes) in runs {
            self.upload(offset, unsafe {
                core::slice::from_raw_parts(host, bytes.to_usize_or_max())
            })?;
        }
        Ok(())
    }
    /// `(host, region offset, bytes)` runs from the device.
    ///
    /// # Safety
    /// Every destination stays writable and unaliased through the call.
    unsafe fn download_runs(
        &mut self,
        runs: &[(*mut u8, u64, u64)],
    ) -> Result<(), String> {
        for &(host, offset, bytes) in runs {
            self.download(offset, unsafe {
                core::slice::from_raw_parts_mut(host, bytes.to_usize_or_max())
            })?;
        }
        Ok(())
    }
    fn load_launcher(&mut self, launcher: &[u8]) -> Result<(), String>;
    /// Runs the launcher with `words` to its exit.
    fn launch(&mut self, words: &[u64]) -> Result<(), String>;
    /// The polylogy graph vertex of the card.
    fn vertex(&self) -> Option<String> {
        None
    }
}

impl LinearDevice for LinearResident {
    fn name(&self) -> &'static str {
        "device"
    }

    fn alias(&self) -> u64 {
        self.region_base() + crate::runtime::pe_bootstrap::HBM_WRITE_BACK_ALIAS
    }

    fn direct(&self) -> u64 {
        self.region_base()
    }

    fn cached(&self) -> bool {
        true
    }

    fn upload(&mut self, offset: u64, bytes: &[u8]) -> Result<(), String> {
        LinearResident::upload(self, offset, bytes).map_err(|error| {
            format!("upload {offset:#x}+{:#x}: {error}", bytes.len())
        })
    }

    fn download(&mut self, offset: u64, out: &mut [u8]) -> Result<(), String> {
        LinearResident::download(self, offset, out).map_err(|error| {
            format!("download {offset:#x}+{:#x}: {error}", out.len())
        })
    }

    fn zero(&mut self, offset: u64, bytes: u64) -> Result<(), String> {
        LinearResident::zero(self, offset, bytes)
            .map_err(|error| format!("zero {offset:#x}+{bytes:#x}: {error}"))
    }

    unsafe fn upload_runs(
        &mut self,
        runs: &[(*const u8, u64, u64)],
    ) -> Result<(), String> {
        unsafe { LinearResident::upload_runs(self, runs) }
            .map_err(|error| format!("upload of {} runs: {error}", runs.len()))
    }

    unsafe fn download_runs(
        &mut self,
        runs: &[(*mut u8, u64, u64)],
    ) -> Result<(), String> {
        unsafe { LinearResident::download_runs(self, runs) }.map_err(|error| {
            format!("download of {} runs: {error}", runs.len())
        })
    }

    fn load_launcher(&mut self, launcher: &[u8]) -> Result<(), String> {
        LinearResident::load_launcher(self, launcher)
            .map_err(|error| format!("launcher load: {error}"))
    }

    fn launch(&mut self, words: &[u64]) -> Result<(), String> {
        self.call(words)
            .map_err(|error| format!("launcher run: {error}"))
    }

    fn vertex(&self) -> Option<String> {
        LinearResident::vertex(self).map(String::from)
    }
}

/// Opens the RNGD PE for a region of `bytes`.
fn open_device(bytes: u64) -> Result<Box<dyn LinearDevice>, String> {
    LinearResident::open(bytes, 60_000)
        .map(|resident| -> Box<dyn LinearDevice> { Box::new(resident) })
        .map_err(|error| format!("RNGD device: {error}"))
}

/// One launch: the status, R0 and the written granules, or the PE fault.
type Launched = Result<(u64, u64, Vec<u32>), String>;

/// The compiled program on its device.
struct Loaded {
    device: Box<dyn LinearDevice>,
    layout: Layout,
    program: LinearProgram,
    /// The next launch runs `ic iallu` first.
    fresh_text: bool,
}

impl Loaded {
    /// Launch words of one call of the record at text `entry`.
    fn words(&self, entry: u64, stack: u64, arguments: &[u64]) -> Vec<u64> {
        let (alias, layout) = (self.device.alias(), self.layout);
        let mut words = vec![0_u64; word::ARGS];
        words[word::LINEAR] = alias;
        words[word::TEXT] = alias + layout.text;
        words[word::RECORD] = entry;
        words[word::REGISTER_FILE] = alias + layout.local;
        words[word::REGISTER_BYTES] =
            self.program.register_file_bytes.next_multiple_of(16);
        words[word::STACK_TOP] = alias + layout.local + LOCAL_BYTES;
        words[word::LOG] = alias + layout.log;
        words[word::LIST] = alias + layout.list;
        words[word::CALL_BLOCK] = alias + layout.call;
        words[word::FLAGS] = if self.device.cached() {
            program::FLAG_CLEAN_WRITTEN
        } else {
            0
        };
        // The launcher reads the upload list the host wrote through the
        // Device map: a cached line of the list (read by an earlier call, or
        // fetched ahead past its end) holds stale pairs, and `dc ivac` over a
        // stale start faults.
        words[word::UPLOADS] = self.device.direct() + layout.uploads;
        words[word::STACK_POINTER] = stack;
        words[word::ARGC] = arguments.len().to_u64();
        words.extend_from_slice(arguments);
        words
    }

    /// One launch after the host wrote `discards` (region offset, bytes):
    /// `Ok(Err(..))` names a PE fault, else (status, R0, written granules).
    fn run(
        &mut self,
        words: &mut [u64],
        discards: &[(u64, u64)],
        capacity: u64,
    ) -> Result<Launched, String> {
        let (alias, layout) = (self.device.alias(), self.layout);
        if self.device.cached() && !discards.is_empty() {
            let mut ranges = discards.to_vec();
            ranges.sort_unstable();
            let coarse = ranges.len().to_u64() > UPLOAD_ENTRIES;
            let mut merged: Vec<(u64, u64)> = Vec::new();
            for (start, bytes) in ranges {
                let (start, end) = if coarse {
                    (
                        start & !(GRANULE - 1),
                        (start + bytes).next_multiple_of(GRANULE),
                    )
                } else {
                    (start, start + bytes)
                };
                match merged.last_mut() {
                    Some(last) if last.1 >= start => last.1 = last.1.max(end),
                    _ => merged.push((start, end)),
                }
            }
            if merged.len().to_u64() > UPLOAD_ENTRIES {
                return Err(format!(
                    "{} upload ranges exceed the list",
                    merged.len()
                ));
            }
            let list = merged
                .iter()
                .flat_map(|&(start, end)| [alias + start, end - start])
                .flat_map(u64::to_le_bytes)
                .collect::<Vec<_>>();
            self.device.upload(layout.uploads, &list)?;
            words[word::FLAGS] |= program::FLAG_DISCARD_UPLOADS;
            words[word::UPLOAD_COUNT] = merged.len().to_u64();
        }
        if let Err(error) = self.device.launch(words) {
            // The page log holds the granules the body marked before the
            // launch stopped answering.
            let mut log = vec![0_u8; program::PAGE_LOG_BYTES.to_usize_or_max()];
            let marked = self
                .device
                .download(layout.log, &mut log)
                .map(|()| {
                    let granules = log
                        .iter()
                        .enumerate()
                        .filter(|&(_, &byte)| byte == 0)
                        .map(|(granule, _)| granule)
                        .collect::<Vec<_>>();
                    format!(
                        "{} granules marked, the lowest {:?}, the highest {:?}",
                        granules.len(),
                        granules.first(),
                        granules.last()
                    )
                })
                .unwrap_or_else(|failure| failure);
            return Ok(Err(format!("{error}; page log: {marked}")));
        }
        let mut block = [0_u8; program::CALL_BLOCK_BYTES];
        self.device.download(layout.call, &mut block)?;
        let field = |at: usize| {
            u64::from_le_bytes(
                block[at * 8..at * 8 + 8].try_into().unwrap_or([0; 8]),
            )
        };
        let (status, answer, count) = (field(0), field(1), field(3));
        let mut list = vec![0_u8; count.to_usize_or_max() * 4];
        self.device.download(layout.list, &mut list)?;
        let granules = list
            .as_chunks::<4>()
            .0
            .iter()
            .map(|bytes| u32::from_le_bytes(*bytes))
            .filter(|&granule| u64::from(granule) * GRANULE < capacity)
            .collect::<Vec<_>>();
        Ok(Ok((status, answer, granules)))
    }

    /// Device bytes of whole `granules`, clipped to the guest window.
    fn granule_bytes(
        &mut self,
        granules: &[u32],
        capacity: u64,
    ) -> Result<Vec<u8>, String> {
        let granule = GRANULE.to_usize_or_max();
        let mut bytes = vec![0_u8; granules.len() * granule];
        let transfers = granules
            .iter()
            .zip(bytes.chunks_mut(granule))
            .map(|(&granule, out)| {
                let start = u64::from(granule) * GRANULE;
                (
                    out.as_mut_ptr(),
                    start,
                    (start + GRANULE).min(capacity) - start,
                )
            })
            .collect::<Vec<_>>();
        unsafe { self.device.download_runs(&transfers) }?;
        Ok(bytes)
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum Admission {
    Admitted,
    Kept,
}

#[derive(Default)]
struct Counters {
    served: u64,
    declined: u64,
    traps: u64,
    uploaded: u64,
    downloaded: u64,
    device_nanos: u64,
    reported: u64,
}

#[derive(Default)]
struct State {
    loaded: Option<Loaded>,
    /// Guest window the device block mirrors.
    base: u64,
    bytes: u64,
    watch: Option<WriteWatch>,
    /// Granules the device block holds nonzero bytes of, at most.
    touched: BTreeSet<u32>,
    admitted: BTreeMap<u32, Admission>,
    /// The interpreter the admissions hold device runs to.
    reference: Option<LinearReference>,
    /// Region ranges (offset, bytes) the host wrote outside a sync: the next
    /// launch discards them from the PE caches.
    stale: Vec<(u64, u64)>,
    /// Sorted page ranges of guest offsets whose host bytes the device block
    /// holds for the leaf calls: each reached the card on a leaf call's read
    /// and stays until a write reaches it.
    valid: Vec<(u64, u64)>,
    /// The objects leaf calls read, by page range of guest offsets: the
    /// reads of each since its bytes last changed.
    objects: BTreeMap<(u64, u64), Object>,
    /// Completed object generations, for the reuse an upload expects.
    reuse: Reuse,
    /// Host seconds one write fault on a write-protected page costs,
    /// measured when the leaf calls' write watch opens.
    fault_seconds: Option<f64>,
    /// Leaf calls counted, the clock of [`Object::last`].
    leaf_reads: u64,
    counters: Counters,
}

/// One object leaf calls read: reads since its bytes last changed, and the
/// leaf call that read it last.
#[derive(Copy, Clone, Debug, Default)]
struct Object {
    reads: u64,
    last: u64,
}

pub(crate) struct LinearExecution {
    poly: Vec<u8>,
    callees: Vec<u32>,
    names: BTreeMap<u32, String>,
    /// Callees whose signature answers a value in R0; the R0 every other
    /// callee leaves stays unread.
    answering: BTreeSet<u32>,
    heap_end: u64,
    phase: AtomicU8,
    wait: bool,
    deployed: (Mutex<bool>, Condvar),
    state: Mutex<State>,
    /// Page-aligned guest host ranges the host operations of the current
    /// work read or write in place.
    host_ranges: Mutex<Vec<(u64, u64)>>,
    /// Page ranges of guest offsets host operations reached since the
    /// previous leaf call settled them: their objects' bytes change.
    host_writes: Mutex<Vec<(u64, u64)>>,
    /// Host address of the guest window the device block mirrors.
    base: AtomicU64,
    started: AtomicU64,
    /// The guest bytes a work of the image addresses.
    capacity: usize,
    placement: Mutex<PerCall>,
}

struct LinearContext {
    execution: Arc<LinearExecution>,
    callee: u32,
}

/// The linear callees of one image: bindings and the execution behind them.
pub(crate) struct LinearModule {
    #[expect(
        clippy::vec_box,
        reason = "each context's address reaches the emitted image, so it \
                  stays where it is allocated"
    )]
    _contexts: Vec<Box<LinearContext>>,
    bindings: Vec<OffloadBinding>,
    execution: Arc<LinearExecution>,
}

static REGISTERED: Mutex<Vec<Weak<LinearExecution>>> = Mutex::new(Vec::new());

/// Binds the call sites of `callees` and starts their deployment; `wait`
/// holds each call until the deployment serves. `registers` names a lane
/// whose call sites hand every argument register and the guest stack
/// pointer (the linear call protocol).
pub(crate) fn open(
    poly: &[u8],
    image: &polytime_core::ir::Image,
    callees: &[crate::compiler::trace::Candidate],
    wait: bool,
    registers: bool,
) -> Result<LinearModule, String> {
    let heap_end =
        polytime_core::geometry::stack_base_for(image.pointer_width())
            .ok_or("the linear class needs the guest stack geometry")?;
    let execution = Arc::new(LinearExecution {
        poly: poly.to_vec(),
        callees: callees.iter().map(|callee| callee.record).collect(),
        names: callees
            .iter()
            .map(|callee| (callee.record, callee.entry.clone()))
            .collect(),
        heap_end,
        answering: callees
            .iter()
            .map(|callee| callee.record)
            .filter(|&record| {
                image
                    .program()
                    .function_by_record(record)
                    .is_none_or(|function| !function.returns.is_empty())
            })
            .collect(),
        phase: AtomicU8::new(DEPLOYING),
        wait,
        deployed: (Mutex::new(false), Condvar::new()),
        state: Mutex::new(State::default()),
        host_ranges: Mutex::new(Vec::new()),
        host_writes: Mutex::new(Vec::new()),
        base: AtomicU64::new(0),
        started: AtomicU64::new(0),
        capacity: super::guest_capacity(poly, image.pointer_width())?,
        placement: Mutex::new(PerCall::new()),
    });
    if let Ok(mut registered) = REGISTERED.lock() {
        registered.retain(|held| held.strong_count() > 0);
        registered.push(Arc::downgrade(&execution));
    }
    let mut contexts = Vec::new();
    let mut bindings = Vec::new();
    for callee in callees {
        for site in &callee.sites {
            let context = Box::new(LinearContext {
                execution: execution.clone(),
                callee: callee.record,
            });
            bindings.push(OffloadBinding {
                caller_record: site.caller_record,
                call_pc: site.call_pc,
                callee_record: site.callee_record,
                entry: self::entry_word(registers),
                context: core::ptr::from_ref::<LinearContext>(&context)
                    .expose_provenance()
                    .to_u64(),
                host_access_entry: 0,
                host_access_pages: 0,
                host_access_base: 0,
                host_access_page_count: 0,
                linear: registers,
            });
            contexts.push(context);
        }
        ::wasm_direct_core::tracing::info!(
            "Polytime linear callee {} ({}) binds {} call sites",
            callee.record,
            callee.entry,
            callee.sites.len()
        );
    }
    let deploying = execution.clone();
    std::thread::Builder::new()
        .name("polytime-npu-linear".into())
        .spawn(move || deploying.deploy())
        .map_err(|error| format!("linear deployment thread: {error}"))?;
    Ok(LinearModule {
        _contexts: contexts,
        bindings,
        execution,
    })
}

/// Notes the guest range `offset..offset + bytes` (every guest byte when
/// `bytes` is `None`) one host operation reads or writes in place: its
/// pages stay with the host while the operation runs, and the objects on
/// them change.
pub(crate) fn note_host_range(offset: u64, bytes: Option<u64>) {
    let Ok(registered) = REGISTERED.lock() else {
        return;
    };
    for execution in registered.iter().filter_map(Weak::upgrade) {
        let base = execution.base.load(Ordering::Acquire);
        if base == 0 {
            continue;
        }
        let (offset, bytes) = match bytes {
            Some(bytes) => (offset, bytes),
            None => (0, execution.capacity.to_u64()),
        };
        if bytes == 0 {
            continue;
        }
        let Ok(mut held) = execution.host_ranges.lock() else {
            continue;
        };
        let Ok(mut writes) = execution.host_writes.lock() else {
            continue;
        };
        let start = base.wrapping_add(offset);
        super::merge_range(
            &mut held,
            (
                start & !(PAGE - 1),
                start.saturating_add(bytes).saturating_add(PAGE - 1)
                    & !(PAGE - 1),
            ),
        );
        super::merge_range(
            &mut writes,
            (
                offset & !(PAGE - 1),
                offset.saturating_add(bytes).saturating_add(PAGE - 1)
                    & !(PAGE - 1),
            ),
        );
    }
}

impl LinearModule {
    pub(crate) fn bindings(&self) -> &[OffloadBinding] {
        &self.bindings
    }

    /// The guest answered one work: its host operations have finished.
    pub(crate) fn answered(&self) {
        if let Ok(mut ranges) = self.execution.host_ranges.lock() {
            ranges.clear();
        }
    }

    /// A guest work ends: the next call mirrors its memory whole again, and
    /// the objects its leaf calls read end their generations.
    pub(crate) fn release_guest_memory(&self) {
        self.execution.base.store(0, Ordering::Release);
        if let Ok(mut state) = self.execution.state.lock() {
            state.base = 0;
            state.bytes = 0;
            state.watch = None;
            end_objects(&mut state);
        }
    }
}

/// The page ranges of guest offsets one leaf call reads: its objects.
fn objects_of(arguments: &[u64], capacity: u64) -> Vec<(u64, u64)> {
    let Some((reads, _)) = q6::ranges(arguments, GUEST_MASK) else {
        return Vec::new();
    };
    reads
        .iter()
        .filter_map(|&(start, length)| {
            let (from, to) = (
                start & !(PAGE - 1),
                start
                    .saturating_add(length)
                    .next_multiple_of(PAGE)
                    .min(capacity),
            );
            (from < to).then_some((from, to))
        })
        .collect()
}

/// The tracked objects overlapping `[from, to)`: the objects are disjoint,
/// so they are the run of keys ending at the last start below `to`.
fn overlapping(
    objects: &BTreeMap<(u64, u64), Object>,
    from: u64,
    to: u64,
) -> Vec<(u64, u64)> {
    objects
        .range(..(to, 0))
        .rev()
        .take_while(|&(&(_, end), _)| end > from)
        .map(|(&key, _)| key)
        .collect()
}

/// The objects overlapping `[from, to)` changed: their generations end and
/// new ones start.
fn restart_overlapping(state: &mut State, from: u64, to: u64) {
    for key in overlapping(&state.objects, from, to) {
        let Some(object) = state.objects.get_mut(&key) else {
            continue;
        };
        let reads = core::mem::take(&mut object.reads);
        state.reuse.completed(reads, (key.1 - key.0) / PAGE);
    }
}

/// Every tracked object ends its generation and leaves.
fn end_objects(state: &mut State) {
    for ((from, to), object) in core::mem::take(&mut state.objects) {
        state.reuse.completed(object.reads, (to - from) / PAGE);
    }
}

/// Host seconds of one write fault on a write-protected page, the mean over
/// a scratch mapping of present anonymous pages.
fn fault_seconds() -> Option<f64> {
    let bytes = (FAULT_PROBE_PAGES * PAGE).to_usize_or_max();
    let map = unsafe {
        polytime_core::linux_abi::mmap(
            core::ptr::null_mut(),
            bytes,
            polytime_core::linux_abi::PROT_READ | polytime_core::linux_abi::PROT_WRITE,
            polytime_core::linux_abi::MAP_PRIVATE | polytime_core::linux_abi::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if map == polytime_core::linux_abi::MAP_FAILED {
        return None;
    }
    let start = map.expose_provenance().to_u64();
    let touch = |value: u8| {
        for page in 0..FAULT_PROBE_PAGES {
            unsafe {
                core::ptr::write_volatile(
                    host_at_mut(start + page * PAGE),
                    value,
                )
            };
        }
    };
    touch(1);
    let measured = WriteWatch::open().ok().and_then(|watch| {
        watch
            .register_range(start, start + FAULT_PROBE_PAGES * PAGE)
            .ok()?;
        watch
            .protect_range(start, start + FAULT_PROBE_PAGES * PAGE)
            .ok()?;
        let began = std::time::Instant::now();
        touch(2);
        Some(began.elapsed().as_secs_f64() / to_f64(FAULT_PROBE_PAGES))
    });
    unsafe { polytime_core::linux_abi::munmap(map, bytes) };
    measured
}

/// Runs of the pages of `[base, base + bytes)` that hold bytes: present or
/// swapped out (`/proc/self/pagemap` bits 63 and 62).
fn present_runs(base: u64, bytes: u64) -> Result<Vec<(u64, u64)>, String> {
    use std::os::unix::fs::FileExt;
    let pagemap = std::fs::File::open("/proc/self/pagemap")
        .map_err(|error| format!("pagemap: {error}"))?;
    let pages = bytes.div_ceil(PAGE);
    let mut entries = vec![0_u8; 8 * PAGEMAP_BATCH.to_usize_or_max()];
    let mut runs: Vec<(u64, u64)> = Vec::new();
    let mut page = 0;
    while page < pages {
        let count = (pages - page).min(PAGEMAP_BATCH);
        let read = &mut entries[..count.to_usize_or_max() * 8];
        pagemap
            .read_exact_at(read, (base / PAGE + page) * 8)
            .map_err(|error| format!("pagemap: {error}"))?;
        for (index, entry) in read.as_chunks::<8>().0.iter().enumerate() {
            let value = u64::from_le_bytes(*entry);
            if value >> 62 == 0 {
                continue;
            }
            let start = base + (page + index.to_u64()) * PAGE;
            match runs.last_mut() {
                Some(last) if last.1 == start => last.1 = start + PAGE,
                _ => runs.push((start, start + PAGE)),
            }
        }
        page += count;
    }
    Ok(runs)
}

/// Granule indices `[first, last]` of the guest offsets `[start, end)`.
fn granules(start: u64, end: u64) -> core::ops::RangeInclusive<u32> {
    let granule = |at: u64| u32::try_from(at / GRANULE).unwrap_or(u32::MAX);
    granule(start)..=granule(end.max(start + 1) - 1)
}

/// `[start, end)` minus `[cut_start, cut_end)`: up to two pieces.
fn without(
    start: u64,
    end: u64,
    (cut_start, cut_end): (u64, u64),
) -> impl Iterator<Item = (u64, u64)> {
    let below = (start, end.min(cut_start));
    let above = (start.max(cut_end), end);
    [below, above].into_iter().filter(|(from, to)| from < to)
}

/// The parts of `[from, to)` the sorted ranges leave out.
fn gaps(ranges: &[(u64, u64)], from: u64, to: u64) -> Vec<(u64, u64)> {
    let mut missing = Vec::new();
    let mut cursor = from;
    for &(start, end) in ranges
        .iter()
        .skip(ranges.partition_point(|&(_, end)| end <= from))
    {
        if start >= to {
            break;
        }
        if start > cursor {
            missing.push((cursor, start));
        }
        cursor = cursor.max(end);
    }
    if cursor < to {
        missing.push((cursor, to));
    }
    missing
}

/// The parts of `[from, to)` the sorted ranges hold.
fn overlaps(ranges: &[(u64, u64)], from: u64, to: u64) -> Vec<(u64, u64)> {
    ranges
        .iter()
        .skip(ranges.partition_point(|&(_, end)| end <= from))
        .take_while(|&&(start, _)| start < to)
        .map(|&(start, end)| (start.max(from), end.min(to)))
        .filter(|(start, end)| start < end)
        .collect()
}

/// The sorted ranges minus `[cut_start, cut_end)`.
fn without_range(ranges: &[(u64, u64)], cut: (u64, u64)) -> Vec<(u64, u64)> {
    ranges
        .iter()
        .flat_map(|&(start, end)| without(start, end, cut))
        .collect()
}

impl LinearExecution {
    fn deploy(self: Arc<Self>) {
        let started = std::time::Instant::now();
        match self.deployment() {
            Ok(name) => {
                self.phase.store(SERVING, Ordering::Release);
                ::wasm_direct_core::tracing::info!(
                    "Polytime linear deployment serves {} callees on the \
                     {name} PE after {:.1} s",
                    self.callees.len(),
                    started.elapsed().as_secs_f64()
                );
            }
            Err(reason) => {
                self.phase.store(CPU_ONLY, Ordering::Release);
                ::wasm_direct_core::tracing::info!(
                    "Polytime linear deployment: {reason}; linear callees keep \
                     their CPU bodies"
                );
            }
        }
        let (lock, ready) = &self.deployed;
        if let Ok(mut done) = lock.lock() {
            *done = true;
        }
        ready.notify_all();
    }

    fn deployment(&self) -> Result<&'static str, String> {
        let compiled = std::time::Instant::now();
        let program = super::cache::prepare_linear(
            &self.poly,
            &self.callees,
            self.heap_end,
        )?;
        ::wasm_direct_core::tracing::info!(
            "Polytime linear program: {} callees, text {} bytes, register file \
             {} bytes, guest frames {} bytes, native stack {}, {} host stubs, \
             in {:.1} s",
            program.entries.len(),
            program.text.len(),
            program.register_file_bytes,
            program.frame_bytes,
            match program.native_stack_bytes {
                0 => String::from("dynamic"),
                bytes => format!("{bytes} bytes"),
            },
            program.host_stubs.len(),
            compiled.elapsed().as_secs_f64()
        );
        if program.register_file_bytes > REGISTER_FILE_LIMIT
            || program.native_stack_bytes > LOCAL_BYTES - REGISTER_FILE_LIMIT
        {
            return Err(format!(
                "register file {} bytes and native stack {} bytes exceed the \
                 local reserve",
                program.register_file_bytes, program.native_stack_bytes
            ));
        }
        let reference = LinearReference::new(&self.poly, self.heap_end)?;
        let layout = Layout::new(program.text.len().to_u64());
        let opened = std::time::Instant::now();
        let mut device = open_device(layout.total)?;
        if device.cached() {
            device.zero(0, GUEST_BLOCK)?;
        }
        device.upload(layout.text, &program.text)?;
        device.upload(
            layout.log,
            &vec![0xff; program::PAGE_LOG_BYTES.to_usize_or_max()],
        )?;
        device.load_launcher(&program::launcher(
            &crate::compiler::target::firmware()?,
        )?)?;
        let name = device.name();
        ::wasm_direct_core::tracing::info!(
            "Polytime linear {name} PE holds a region of {} bytes after {:.1} \
             s",
            layout.total,
            opened.elapsed().as_secs_f64()
        );
        if let Some(vertex) = device.vertex() {
            match efficiency::open(&vertex) {
                Ok(route) => {
                    if let Ok(mut placement) = self.placement.lock() {
                        placement.attach(route);
                    }
                }
                Err(error) => {
                    ::wasm_direct_core::tracing::warn!(
                        "Polytime placement: {error}; the efficiency leaves \
                         the transfer out"
                    );
                }
            }
        }
        let mut state = self.state.lock().map_err(|_| "linear state lock")?;
        state.loaded = Some(Loaded {
            device,
            layout,
            program,
            fresh_text: true,
        });
        state.reference = Some(reference);
        Ok(name)
    }

    fn await_deployment(&self) {
        if self.phase.load(Ordering::Acquire) != DEPLOYING {
            return;
        }
        let (lock, ready) = &self.deployed;
        let Ok(mut done) = lock.lock() else { return };
        while !*done {
            done = match ready.wait(done) {
                Ok(done) => done,
                Err(_) => return,
            };
        }
    }

    /// Mirror the guest window: whole on a new window, else the page runs
    /// any write reached since the previous call. Answers the uploaded runs.
    fn sync(
        &self,
        state: &mut State,
        memory: u64,
        capacity: u64,
    ) -> Result<Vec<(u64, u64)>, String> {
        let runs = if state.base != memory
            || state.bytes != capacity
            || state.watch.is_none()
        {
            let stale = core::mem::take(&mut state.touched);
            let loaded = state.loaded.as_mut().ok_or("linear program")?;
            let mut first = None;
            for granule in stale.iter().copied().chain([u32::MAX]) {
                match first {
                    Some((from, to)) if granule == to + 1 => {
                        first = Some((from, granule))
                    }
                    Some((from, to)) => {
                        let start = u64::from(from) * GRANULE;
                        loaded.device.zero(
                            start,
                            (u64::from(to) + 1) * GRANULE - start,
                        )?;
                        state.stale.push((
                            start,
                            (u64::from(to) + 1) * GRANULE - start,
                        ));
                        first =
                            (granule != u32::MAX).then_some((granule, granule));
                    }
                    None => {
                        first =
                            (granule != u32::MAX).then_some((granule, granule))
                    }
                }
            }
            state.watch = None;
            // Present pages first: write-protection markers read as swapped
            // pages in the page map.
            let present = present_runs(memory, capacity)?;
            let watch = WriteWatch::open()
                .map_err(|error| format!("write watch: {error}"))?;
            watch
                .watch_range(memory, memory + capacity)
                .map_err(|error| format!("write watch range: {error}"))?;
            state.watch = Some(watch);
            state.base = memory;
            state.bytes = capacity;
            self.base.store(memory, Ordering::Release);
            present
        } else {
            state
                .watch
                .as_ref()
                .ok_or("write watch")?
                .take_written_runs(memory, memory + capacity)
                .map_err(|error| format!("write scan: {error}"))?
        };
        let runs = runs
            .into_iter()
            .filter_map(|(start, end)| {
                let (start, end) =
                    (start.max(memory), end.min(memory + capacity));
                (start < end).then_some((start - memory, end - memory))
            })
            .collect::<Vec<_>>();
        if runs.is_empty() {
            return Ok(runs);
        }
        let loaded = state.loaded.as_mut().ok_or("linear program")?;
        let transfers = runs
            .iter()
            .map(|&(start, end)| (host_at(memory + start), start, end - start))
            .collect::<Vec<_>>();
        unsafe { loaded.device.upload_runs(&transfers) }?;
        for &(start, end) in &runs {
            state.counters.uploaded += end - start;
            state.touched.extend(granules(start, end));
        }
        Ok(runs)
    }

    /// Return the device block's `granules` to the host bytes.
    fn restore(
        &self,
        state: &mut State,
        granules: &[u32],
        memory: u64,
        capacity: u64,
    ) -> Result<(), String> {
        let loaded = state.loaded.as_mut().ok_or("linear program")?;
        let transfers = granules
            .iter()
            .filter_map(|&granule| {
                let start = u64::from(granule) * GRANULE;
                let end = (start + GRANULE).min(capacity);
                (start < end)
                    .then(|| (host_at(memory + start), start, end - start))
            })
            .collect::<Vec<_>>();
        unsafe { loaded.device.upload_runs(&transfers) }?;
        state
            .stale
            .extend(transfers.iter().map(|&(_, start, bytes)| (start, bytes)));
        Ok(())
    }

    /// One served or admitted call of `callee`: what the device call cost
    /// when the device answered it, `Ok(None)` when its CPU body runs.
    unsafe fn call(
        &self,
        callee: u32,
        file: *mut u64,
        memory: *mut u8,
        capacity: u64,
        stack: u64,
    ) -> Result<Option<DeviceCall>, String> {
        let called = std::time::Instant::now();
        let mut guard = self.state.lock().map_err(|_| "linear state lock")?;
        let state = &mut *guard;
        let memory = memory.expose_provenance().to_u64();
        let admission = state.admitted.get(&callee).copied();
        if admission == Some(Admission::Kept) {
            return Ok(None);
        }
        let Some(frame_bytes) = state
            .loaded
            .as_ref()
            .map(|loaded| loaded.program.frame_bytes)
        else {
            return Ok(None);
        };
        if stack > capacity || stack < self.heap_end.saturating_add(frame_bytes)
        {
            state.counters.declined += 1;
            return Ok(None);
        }
        if state
            .loaded
            .as_ref()
            .is_some_and(|loaded| loaded.program.leaves.contains(&callee))
        {
            let arguments =
                unsafe { core::slice::from_raw_parts(file, ARGUMENTS) }
                    .to_vec();
            return unsafe {
                self.leaf_call(
                    state, callee, &arguments, memory, capacity, stack, called,
                )
            };
        }
        let synced = std::time::Instant::now();
        let mut uploaded = self.sync(state, memory, capacity)?;
        let upload_seconds = synced.elapsed().as_secs_f64();
        let uploaded_bytes =
            uploaded.iter().map(|(start, end)| end - start).sum::<u64>();
        if admission.is_none() {
            // The reference reads the host's dead frames: the device holds
            // the same bytes there.
            let frames =
                (stack.saturating_sub(frame_bytes).max(self.heap_end), stack);
            let loaded = state.loaded.as_mut().ok_or("linear program")?;
            unsafe {
                loaded.device.upload_runs(&[(
                    host_at(memory + frames.0),
                    frames.0,
                    frames.1 - frames.0,
                )])
            }?;
            state.touched.extend(granules(frames.0, frames.1));
            uploaded.push(frames);
        }
        // Host operations in flight write their pages while the device
        // runs: keep what they held at launch.
        let snapshot = self
            .host_ranges
            .lock()
            .map(|ranges| {
                ranges
                    .iter()
                    .filter_map(|&(start, end)| {
                        let (start, end) =
                            (start.max(memory), end.min(memory + capacity));
                        (start < end).then(|| {
                            (
                                start - memory,
                                unsafe {
                                    core::slice::from_raw_parts(
                                        host_at(start),
                                        (end - start).to_usize_or_max(),
                                    )
                                }
                                .to_vec(),
                            )
                        })
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let arguments =
            unsafe { core::slice::from_raw_parts(file, ARGUMENTS) }.to_vec();
        let started = std::time::Instant::now();
        let loaded = state.loaded.as_mut().ok_or("linear program")?;
        let entry =
            loaded.program.entry(callee).ok_or("linear callee entry")?;
        let words = loaded.words(entry, stack, &arguments);
        let mut first = words.clone();
        if loaded.fresh_text {
            first[word::FLAGS] |= program::FLAG_IC_IALLU;
        }
        let mut discards = uploaded
            .iter()
            .map(|&(start, end)| (start, end - start))
            .collect::<Vec<_>>();
        discards.append(&mut state.stale);
        if admission.is_none() {
            ::wasm_direct_core::tracing::info!(
                "Polytime linear callee {callee} ({}) enters the device for \
                 its admission: guest stack {stack:#x}, arguments {:x?}, \
                 {uploaded_bytes} bytes up in {upload_seconds:.3} s",
                self.names.get(&callee).map_or("", String::as_str),
                &arguments[..ARGUMENTS.min(8)]
            );
        }
        let loaded = state.loaded.as_mut().ok_or("linear program")?;
        let ran = loaded.run(&mut first, &discards, capacity)?;
        let run_seconds = started.elapsed().as_secs_f64();
        if admission.is_none() {
            ::wasm_direct_core::tracing::info!(
                "Polytime linear callee {callee} leaves the device after \
                 {run_seconds:.3} s: {:?}",
                ran.as_ref().map(|&(status, answer, ref granules)| (
                    status,
                    answer,
                    granules.len()
                ))
            );
        }
        loaded.fresh_text = false;
        let (status, answer, granules) = match ran {
            Ok(ran) => ran,
            Err(error) => {
                // The device state is unknown past a PE fault: the callee
                // keeps its CPU body and the next call mirrors anew. The
                // device bytes of every run this call uploaded hold against
                // the host bytes, so the report tells a stale mirror from a
                // body that runs away.
                let mirror = uploaded
                    .iter()
                    .map(|&(start, end)| {
                        let mut device =
                            vec![0_u8; (end - start).to_usize_or_max()];
                        loaded.device.download(start, &mut device)?;
                        let host = unsafe {
                            core::slice::from_raw_parts(
                                host_at(memory + start),
                                device.len(),
                            )
                        };
                        Ok(device
                            .iter()
                            .zip(host)
                            .position(|(device, host)| device != host)
                            .map(|at| {
                                (
                                    start + at.to_u64(),
                                    device
                                        .iter()
                                        .zip(host)
                                        .filter(|(device, host)| device != host)
                                        .count(),
                                )
                            }))
                    })
                    .collect::<Result<Vec<_>, String>>()
                    .map(|runs| {
                        let differing =
                            runs.iter().flatten().collect::<Vec<_>>();
                        format!(
                            "{} of {} uploaded runs differ on the device, \
                             {} bytes, the first at {:#x?}",
                            differing.len(),
                            runs.len(),
                            differing
                                .iter()
                                .map(|(_, count)| count)
                                .sum::<usize>(),
                            differing.first().map(|(at, _)| at)
                        )
                    })
                    .unwrap_or_else(|failure| failure);
                state.admitted.insert(callee, Admission::Kept);
                state.base = 0;
                ::wasm_direct_core::tracing::warn!(
                    "Polytime linear callee {callee} ({}): {error}; {mirror}; \
                     it keeps its CPU body",
                    self.names.get(&callee).map_or("", String::as_str)
                );
                return Ok(None);
            }
        };
        state.counters.device_nanos +=
            u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        state.touched.extend(granules.iter().copied());
        if status != 0 {
            // A trap or a host service: the host bytes stand for the call.
            state.counters.traps += 1;
            self.restore(state, &granules, memory, capacity)?;
            if state.counters.traps.is_power_of_two() {
                ::wasm_direct_core::tracing::info!(
                    "Polytime linear callee {callee} traps on the device \
                     (status {status}, R0 {answer:#x}); {} traps, the CPU \
                     body answers",
                    state.counters.traps
                );
            }
            return Ok(None);
        }
        if admission.is_none()
            && !self.admit(
                state,
                callee,
                &arguments,
                (answer, &granules),
                memory,
                capacity,
                stack,
            )?
        {
            return Ok(None);
        }
        // Served: the written bytes outside the dead frames come back.
        let dead = (self.heap_end, stack);
        let pieces = granules
            .iter()
            .flat_map(|&granule| {
                let start = u64::from(granule) * GRANULE;
                without(start, (start + GRANULE).min(capacity), dead)
            })
            .collect::<Vec<_>>();
        let total = pieces.iter().map(|(start, end)| end - start).sum::<u64>();
        let mut bytes = vec![0_u8; total.to_usize_or_max()];
        {
            let loaded = state.loaded.as_mut().ok_or("linear program")?;
            let mut at = 0_usize;
            let transfers = pieces
                .iter()
                .map(|&(start, end)| {
                    let length = (end - start).to_usize_or_max();
                    let out = unsafe { bytes.as_mut_ptr().add(at) };
                    at += length;
                    (out, start, end - start)
                })
                .collect::<Vec<_>>();
            unsafe { loaded.device.download_runs(&transfers) }?;
        }
        state.counters.downloaded += total;
        let mut at = 0_usize;
        for &(start, end) in &pieces {
            let length = (end - start).to_usize_or_max();
            let device = &mut bytes[at..at + length];
            for (origin, held) in &snapshot {
                let (from, to) =
                    (start.max(*origin), end.min(origin + held.len().to_u64()));
                for offset in from..to {
                    let index = (offset - start).to_usize_or_max();
                    if device[index]
                        == held[(offset - origin).to_usize_or_max()]
                    {
                        device[index] = unsafe { *host_at(memory + offset) };
                    }
                }
            }
            // Only bytes that differ reach the guest: read-only pages and
            // pages a native-address store marked stay as they are.
            let host = unsafe {
                core::slice::from_raw_parts_mut(
                    host_at_mut(memory + start),
                    length,
                )
            };
            for (held, came) in host.chunks_mut(64).zip(device.chunks(64)) {
                if held != came {
                    held.copy_from_slice(came);
                }
            }
            at += length;
        }
        // The bytes just written mirror the device already.
        if let Some(watch) = state.watch.as_ref() {
            for &(start, end) in &pieces {
                watch
                    .take_written_runs(
                        (memory + start) & !(PAGE - 1),
                        (memory + end).next_multiple_of(PAGE),
                    )
                    .map_err(|error| format!("write scan: {error}"))?;
            }
        }
        unsafe {
            *file = answer;
        }
        state.counters.served += 1;
        let counters = &mut state.counters;
        if counters.served.is_power_of_two()
            && counters.served != counters.reported
        {
            counters.reported = counters.served;
            ::wasm_direct_core::tracing::warn!(
                "Polytime linear: {} device calls in {:.3} s on the device \
                 side, {} bytes up, {} bytes down, {} traps, {} declined",
                counters.served,
                Duration::from_nanos(counters.device_nanos).as_secs_f64(),
                counters.uploaded,
                counters.downloaded,
                counters.traps,
                counters.declined
            );
        }
        let rest_seconds =
            (called.elapsed().as_secs_f64() - upload_seconds - run_seconds)
                .max(0.0);
        Ok(Some(DeviceCall {
            run_seconds,
            uploaded: uploaded_bytes,
            upload_seconds,
            downloaded: total,
            rest_seconds,
            admission: admission.is_none(),
        }))
    }

    /// Whether the device serves `callee`'s calls.
    fn serves(&self, callee: u32) -> bool {
        self.phase.load(Ordering::Acquire) == SERVING
            && self.state.lock().is_ok_and(|state| {
                state.admitted.get(&callee) != Some(&Admission::Kept)
            })
    }

    /// What the next device call of `callee` moves to the card: for a leaf,
    /// the pages of its objects the device block lacks, the calls expected
    /// to share their upload (each object's remaining reads by
    /// [`Reuse::remaining`], weighed by its pending bytes) and the write
    /// faults those pages cost when the host refills them; for every other
    /// callee, every present page of a window the device block leaves
    /// unmirrored so far, or the pages writes reached since the last sync.
    fn pending(
        &self,
        callee: u32,
        arguments: &[u64],
        memory: u64,
        capacity: u64,
    ) -> Option<Pending> {
        let state = self.state.lock().ok()?;
        let fresh = state.base == memory
            && state.bytes == capacity
            && state.watch.is_some();
        if state
            .loaded
            .as_ref()
            .is_some_and(|loaded| loaded.program.leaves.contains(&callee))
        {
            let (mut bytes, mut shared) = (0_u64, 0.0_f64);
            for (from, to) in objects_of(arguments, capacity) {
                let moved = if fresh {
                    gaps(&state.valid, from, to)
                        .iter()
                        .map(|(start, end)| end - start)
                        .sum()
                } else {
                    to - from
                };
                let seen = state
                    .objects
                    .get(&(from, to))
                    .map_or(0, |object| object.reads);
                bytes += moved;
                shared += to_f64(moved) / state.reuse.remaining(seen);
            }
            let reuse = if shared > 0.0 {
                to_f64(bytes) / shared
            } else {
                1.0
            };
            let refill_seconds =
                state.fault_seconds.unwrap_or(0.0) * to_f64(bytes / PAGE);
            return Some(Pending {
                bytes,
                reuse,
                refill_seconds,
            });
        }
        let bytes = if !fresh {
            present_runs(memory, capacity)
                .ok()?
                .iter()
                .map(|(start, end)| end - start)
                .sum()
        } else {
            state
                .watch
                .as_ref()?
                .written_runs(memory, memory + capacity)
                .ok()?
                .iter()
                .map(|(start, end)| end - start)
                .sum()
        };
        Some(Pending {
            bytes,
            reuse: 1.0,
            refill_seconds: 0.0,
        })
    }

    /// Before one call of the leaf `callee` reads its objects: the host
    /// operations since the previous leaf call and the writes that reached
    /// pages of the call's objects the device block holds end those objects'
    /// generations, and those pages leave the valid set, so the next device
    /// read uploads them again.
    fn settle(
        &self,
        callee: u32,
        arguments: &[u64],
        memory: u64,
        capacity: u64,
    ) {
        let writes = self
            .host_writes
            .lock()
            .map(|mut held| core::mem::take(&mut *held))
            .unwrap_or_default();
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        let state = &mut *guard;
        if !state
            .loaded
            .as_ref()
            .is_some_and(|loaded| loaded.program.leaves.contains(&callee))
        {
            return;
        }
        for (from, to) in writes {
            restart_overlapping(state, from, to);
        }
        if state.base != memory || state.bytes != capacity {
            return;
        }
        let Some(watch) = state.watch.as_ref() else {
            return;
        };
        let mut written = Vec::new();
        for (from, to) in objects_of(arguments, capacity) {
            for (held, stop) in overlaps(&state.valid, from, to) {
                let Ok(runs) =
                    watch.take_written_runs(memory + held, memory + stop)
                else {
                    return;
                };
                written.extend(runs.into_iter().map(|(begin, end)| {
                    (
                        begin.max(memory + held) - memory,
                        end.min(memory + stop) - memory,
                    )
                }));
            }
        }
        for range in written {
            state.valid = without_range(&state.valid, range);
            restart_overlapping(state, range.0, range.1);
        }
    }

    /// After one call of the leaf `callee`: each object it read counts the
    /// read. A new object first ends the generations of the objects it
    /// overlaps, and past [`OBJECT_LIMIT`] the least recently read leaves.
    fn count_reads(&self, callee: u32, arguments: &[u64], capacity: u64) {
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        let state = &mut *guard;
        if !state
            .loaded
            .as_ref()
            .is_some_and(|loaded| loaded.program.leaves.contains(&callee))
        {
            return;
        }
        state.leaf_reads += 1;
        let clock = state.leaf_reads;
        for key in objects_of(arguments, capacity) {
            if !state.objects.contains_key(&key) {
                let mut leaving = overlapping(&state.objects, key.0, key.1);
                if state.objects.len() >= OBJECT_LIMIT {
                    leaving.extend(
                        state
                            .objects
                            .iter()
                            .min_by_key(|(_, object)| object.last)
                            .map(|(&key, _)| key),
                    );
                }
                for other in leaving {
                    if let Some(object) = state.objects.remove(&other) {
                        state.reuse.completed(
                            object.reads,
                            (other.1 - other.0) / PAGE,
                        );
                    }
                }
            }
            let object = state.objects.entry(key).or_default();
            object.reads += 1;
            object.last = clock;
        }
    }

    /// One call of a leaf callee: the card reads the guest ranges the
    /// argument words name and writes the total. The pages of those ranges
    /// reach the card on their first read and again after a write reaches
    /// them; the call's written range comes back alone. The first call runs
    /// the PolyASM interpreter over a copy of the pre-call guest memory: equal
    /// written bytes and no interpreter write outside them and the dead
    /// frames admit the callee.
    #[allow(clippy::too_many_arguments)]
    unsafe fn leaf_call(
        &self,
        state: &mut State,
        callee: u32,
        arguments: &[u64],
        memory: u64,
        capacity: u64,
        stack: u64,
        called: std::time::Instant,
    ) -> Result<Option<DeviceCall>, String> {
        let Some((reads, (total, total_bytes))) =
            q6::ranges(arguments, GUEST_MASK)
        else {
            return Ok(None);
        };
        if reads.iter().chain([&(total, total_bytes)]).any(
            |&(start, length)| {
                start.checked_add(length).is_none_or(|end| end > capacity)
            },
        ) {
            state.counters.declined += 1;
            return Ok(None);
        }
        let synced = std::time::Instant::now();
        if state.base != memory
            || state.bytes != capacity
            || state.watch.is_none()
        {
            state.watch = None;
            // Registered with no page protected: a write costs a fault only
            // on the pages the device block holds.
            let watch = WriteWatch::open()
                .map_err(|error| format!("write watch: {error}"))?;
            watch
                .register_range(memory, memory + capacity)
                .map_err(|error| format!("write watch range: {error}"))?;
            state.watch = Some(watch);
            state.base = memory;
            state.bytes = capacity;
            state.valid.clear();
            end_objects(state);
            if state.fault_seconds.is_none() {
                state.fault_seconds = fault_seconds();
                ::wasm_direct_core::tracing::info!(
                    "Polytime linear leaf write fault: {:.3} us per protected \
                     page",
                    state.fault_seconds.unwrap_or(0.0) * 1e6
                );
            }
            self.base.store(memory, Ordering::Release);
        }
        let mut runs: Vec<(u64, u64)> = Vec::new();
        for (start, length) in reads {
            let (from, to) = (
                start & !(PAGE - 1),
                (start + length).next_multiple_of(PAGE).min(capacity),
            );
            if from >= to {
                continue;
            }
            let watch = state.watch.as_ref().ok_or("write watch")?;
            for (held, stop) in overlaps(&state.valid, from, to) {
                for (begin, end) in watch
                    .take_written_runs(memory + held, memory + stop)
                    .map_err(|error| format!("write scan: {error}"))?
                {
                    super::merge_range(
                        &mut runs,
                        (
                            begin.max(memory + held) - memory,
                            end.min(memory + stop) - memory,
                        ),
                    );
                }
            }
            // Pages protected ahead of their upload: a write past the
            // protection reports, so the upload stays ahead of it.
            for (gap, stop) in gaps(&state.valid, from, to) {
                watch
                    .protect_range(memory + gap, memory + stop)
                    .map_err(|error| format!("write protect: {error}"))?;
                super::merge_range(&mut runs, (gap, stop));
            }
            super::merge_range(&mut state.valid, (from, to));
        }
        let uploaded = runs.iter().map(|(start, end)| end - start).sum::<u64>();
        let loaded = state.loaded.as_mut().ok_or("linear program")?;
        let transfers = runs
            .iter()
            .map(|&(start, end)| (host_at(memory + start), start, end - start))
            .collect::<Vec<_>>();
        unsafe { loaded.device.upload_runs(&transfers) }?;
        for &(start, end) in &runs {
            state.touched.extend(granules(start, end));
        }
        state.counters.uploaded += uploaded;
        let upload_seconds = synced.elapsed().as_secs_f64();
        let started = std::time::Instant::now();
        let loaded = state.loaded.as_mut().ok_or("linear program")?;
        let entry =
            loaded.program.entry(callee).ok_or("linear callee entry")?;
        let mut words = loaded.words(entry, stack, arguments);
        if loaded.fresh_text {
            words[word::FLAGS] |= program::FLAG_IC_IALLU;
        }
        let mut discards = runs
            .iter()
            .map(|&(start, end)| (start, end - start))
            .collect::<Vec<_>>();
        discards.append(&mut state.stale);
        let loaded = state.loaded.as_mut().ok_or("linear program")?;
        let ran = loaded.run(&mut words, &discards, capacity)?;
        let run_seconds = started.elapsed().as_secs_f64();
        loaded.fresh_text = false;
        let (status, granules) = match ran {
            Ok((status, _, granules)) => (status, granules),
            Err(error) => {
                state.admitted.insert(callee, Admission::Kept);
                state.base = 0;
                ::wasm_direct_core::tracing::warn!(
                    "Polytime linear callee {callee} ({}): {error}; it keeps \
                     its CPU body",
                    self.names.get(&callee).map_or("", String::as_str)
                );
                return Ok(None);
            }
        };
        state.counters.device_nanos += from_f64(run_seconds * 1e9);
        state.touched.extend(granules.iter().copied());
        // The card holds the call's bytes of the total's pages and stale
        // bytes around them: those pages read anew on their next leaf read.
        let written_pages = (
            total & !(PAGE - 1),
            (total + total_bytes).next_multiple_of(PAGE),
        );
        state.valid = without_range(&state.valid, written_pages);
        if status != 0 {
            state.counters.traps += 1;
            return Ok(None);
        }
        let mut result = vec![0_u8; total_bytes.to_usize_or_max()];
        state
            .loaded
            .as_mut()
            .ok_or("linear program")?
            .device
            .download(total, &mut result)?;
        let admission = !state.admitted.contains_key(&callee);
        if admission {
            let name = self.names.get(&callee).map_or("", String::as_str);
            let mut replica =
                super::classes::GuestMemory::new(capacity.to_usize_or_max())?;
            let reference =
                state.reference.as_ref().ok_or("linear reference")?;
            let checked = unsafe {
                reference.call(
                    callee,
                    replica.base,
                    host_at(memory),
                    capacity,
                    arguments,
                    stack,
                )
            }
            .and_then(|call| {
                let dead = (self.heap_end, stack);
                if let Some(page) =
                    call.pages.iter().map(|&page| page * PAGE).find(|&page| {
                        (page >= written_pages.1
                            || page + PAGE <= written_pages.0)
                            && (page < dead.0 || page >= dead.1)
                    })
                {
                    return Err(format!(
                        "the interpreter writes guest page \
                                        {page:#x} outside the total"
                    ));
                }
                let expected = replica
                    .bytes(total, total_bytes.to_usize_or_max())
                    .to_vec();
                if expected != result {
                    return Err(format!(
                        "total {result:02x?} on the device, \
                                        {expected:02x?} in the interpreter"
                    ));
                }
                Ok(())
            });
            match checked {
                Ok(()) => {
                    state.admitted.insert(callee, Admission::Admitted);
                    ::wasm_direct_core::tracing::info!(
                        "Polytime linear leaf callee {callee} ({name}) is \
                         admitted: the device and the PolyASM interpreter \
                         write equal totals"
                    );
                }
                Err(reason) => {
                    state.admitted.insert(callee, Admission::Kept);
                    ::wasm_direct_core::tracing::warn!(
                        "Polytime linear leaf callee {callee} ({name}) keeps \
                         its CPU body: {reason}"
                    );
                    return Ok(None);
                }
            }
        }
        unsafe {
            core::ptr::copy_nonoverlapping(
                result.as_ptr(),
                host_at_mut(memory + total),
                result.len(),
            )
        };
        state.counters.downloaded += total_bytes;
        state.counters.served += 1;
        let counters = &mut state.counters;
        if counters.served.is_power_of_two()
            && counters.served != counters.reported
        {
            counters.reported = counters.served;
            ::wasm_direct_core::tracing::warn!(
                "Polytime linear: {} device calls in {:.3} s on the device \
                 side, {} bytes up, {} bytes down, {} traps, {} declined",
                counters.served,
                Duration::from_nanos(counters.device_nanos).as_secs_f64(),
                counters.uploaded,
                counters.downloaded,
                counters.traps,
                counters.declined
            );
        }
        let rest_seconds =
            (called.elapsed().as_secs_f64() - upload_seconds - run_seconds)
                .max(0.0);
        Ok(Some(DeviceCall {
            run_seconds,
            uploaded,
            upload_seconds,
            downloaded: total_bytes,
            rest_seconds,
            admission,
        }))
    }

    /// The first call of `callee` ran on the device with `answer` and
    /// `written` granules: the interpreter runs it over a copy of the
    /// pre-call guest memory. `Ok(true)` admits the callee and keeps the
    /// device result for this call; `Ok(false)` restores the device block,
    /// and the CPU body answers.
    #[allow(clippy::too_many_arguments)]
    fn admit(
        &self,
        state: &mut State,
        callee: u32,
        arguments: &[u64],
        (answer, written): (u64, &[u32]),
        memory: u64,
        capacity: u64,
        stack: u64,
    ) -> Result<bool, String> {
        let name = self.names.get(&callee).map_or("", String::as_str);
        let started = std::time::Instant::now();
        ::wasm_direct_core::tracing::info!(
            "Polytime linear admission of callee {callee} ({name}) steps its \
             reference call"
        );
        let mut replica =
            super::classes::GuestMemory::new(capacity.to_usize_or_max())?;
        let reference = state.reference.as_ref().ok_or("linear reference")?;
        let called = unsafe {
            reference.call(
                callee,
                replica.base,
                host_at(memory),
                capacity,
                arguments,
                stack,
            )
        };
        let host = |offset: u64| unsafe { *host_at(memory + offset) };
        let dead = (self.heap_end, stack);
        let mut differing = Vec::new();
        let called = called
            .inspect_err(|error| {
                ::wasm_direct_core::tracing::warn!(
                    "Polytime linear admission of callee {callee} ({name}): \
                     {error}"
                );
            })
            .ok();
        let reference_answer = called.as_ref().map(|call| call.answer);
        let pages = called.as_ref().map_or(&[][..], |call| &call.pages[..]);
        // The copy holds the pages the reference touched; every other byte
        // reads as the host's.
        let expected = |replica: &mut super::classes::GuestMemory,
                        offset: u64| match &called {
            Some(call) if call.copied(offset / PAGE) => {
                replica.bytes(offset, 1)[0]
            }
            _ => host(offset),
        };
        let loaded = state.loaded.as_mut().ok_or("linear program")?;
        let device_bytes = loaded.granule_bytes(written, capacity)?;
        if reference_answer.is_some() {
            for (ordinal, &granule) in written.iter().enumerate() {
                let start = u64::from(granule) * GRANULE;
                for (from, to) in
                    without(start, (start + GRANULE).min(capacity), dead)
                {
                    for offset in from..to {
                        let got = device_bytes[ordinal
                            * GRANULE.to_usize_or_max()
                            + (offset - start).to_usize_or_max()];
                        let want = expected(&mut replica, offset);
                        if got != want {
                            differing.push((offset, got, want));
                        }
                    }
                }
            }
            for page in pages.iter().map(|&page| page * PAGE).filter(|&page| {
                page < capacity
                    && written
                        .binary_search(
                            &u32::try_from(page / GRANULE).unwrap_or(u32::MAX),
                        )
                        .is_err()
            }) {
                for (from, to) in
                    without(page, (page + PAGE).min(capacity), dead)
                {
                    let held =
                        replica.bytes(from, (to - from).to_usize_or_max());
                    for (index, &want) in held.iter().enumerate() {
                        let offset = from + index.to_u64();
                        if host(offset) != want {
                            differing.push((offset, host(offset), want));
                        }
                    }
                }
            }
        }
        let answered = reference_answer.is_some_and(|expected| {
            expected == answer || !self.answering.contains(&callee)
        });
        if answered && differing.is_empty() {
            state.admitted.insert(callee, Admission::Admitted);
            ::wasm_direct_core::tracing::info!(
                "Polytime linear callee {callee} ({name}) is admitted: the \
                 device and the PolyASM interpreter leave equal bytes over {} \
                 written granules and {} written pages, answer {answer:#x}, \
                 reference in {:.2} s",
                written.len(),
                pages.len(),
                started.elapsed().as_secs_f64()
            );
            return Ok(true);
        }
        state.admitted.insert(callee, Admission::Kept);
        if !differing.is_empty() {
            ::wasm_direct_core::tracing::info!(
                "Polytime linear admission of callee {callee}: {} bytes differ \
                 (offset, device, interpreter), first {:x?}",
                differing.len(),
                &differing[..differing.len().min(24)]
            );
        }
        // `--polytime-npu-dump <dir>` keeps the device and interpreter
        // bytes of the written granules of a stopped admission.
        if let Some(directory) = crate::offload::settings().npu_dump.clone() {
            let expected = written
                .iter()
                .flat_map(|&granule| {
                    let start = u64::from(granule) * GRANULE;
                    (start..(start + GRANULE).min(capacity))
                        .map(|offset| expected(&mut replica, offset))
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>();
            let granule_text = written
                .iter()
                .map(|granule| format!("{granule}\n"))
                .collect::<String>();
            let stored = std::fs::create_dir_all(&directory)
                .and_then(|()| {
                    std::fs::write(
                        directory.join(format!("{callee}-device.bin")),
                        &device_bytes,
                    )
                })
                .and_then(|()| {
                    std::fs::write(
                        directory.join(format!("{callee}-interpreter.bin")),
                        &expected,
                    )
                })
                .and_then(|()| {
                    std::fs::write(
                        directory.join(format!("{callee}-granules.txt")),
                        granule_text,
                    )
                });
            if let Err(error) = stored {
                ::wasm_direct_core::tracing::warn!(
                    "Polytime linear dump {}: {error}",
                    directory.display()
                );
            }
        }
        match (reference_answer, differing.first()) {
            (_, Some(&(offset, device, expected))) => {
                ::wasm_direct_core::tracing::info!(
                    "Polytime linear callee {callee} ({name}) keeps its CPU \
                     body: guest byte {offset:#x} differs (device \
                     {device:#x}, interpreter {expected:#x})"
                );
            }
            (Some(expected), None) if !answered => {
                ::wasm_direct_core::tracing::warn!(
                    "Polytime linear callee {callee} ({name}) keeps its CPU \
                     body: answer {answer:#x} on the device, {expected:#x} in \
                     the interpreter"
                );
            }
            _ => {
                ::wasm_direct_core::tracing::warn!(
                    "Polytime linear callee {callee} ({name}) keeps its CPU \
                     body"
                );
            }
        }
        self.restore(state, written, memory, capacity)?;
        Ok(false)
    }
}

/// The address of the call-site entry of the protocol the lane hands, as
/// the word a binding hands the emitted image: [`linear_call`] where
/// `registers` names the linear call protocol, [`linear_source_call`] for
/// the source call protocol.
#[expect(
    clippy::as_conversions,
    reason = "a function item reaches its entry address through a pointer \
              cast alone"
)]
fn entry_word(registers: bool) -> u64 {
    if registers {
        (linear_call as *const ()).addr().to_u64()
    } else {
        (linear_source_call as *const ()).addr().to_u64()
    }
}

/// The call-site entry of the source call protocol: `file` is the guest
/// register file, the guest stack pointer among it.
unsafe extern "C" fn linear_source_call(
    file: *mut u64,
    memory: *mut u8,
    context: *const LinearContext,
) -> u64 {
    let stack = if file.is_null() {
        0
    } else {
        unsafe {
            file.add(usize::from(
                polyasm_format::executable::STACK_POINTER.number(),
            ))
            .read()
        }
    };
    unsafe { linear_call(file, memory, context, stack) }
}

/// The host byte at address `at` of a guest window this process maps.
fn host_at(at: u64) -> *const u8 {
    core::ptr::with_exposed_provenance(at.to_usize_or_max())
}

/// The writable host byte at address `at` of a guest window this process
/// maps.
fn host_at_mut(at: u64) -> *mut u8 {
    core::ptr::with_exposed_provenance_mut(at.to_usize_or_max())
}

/// The call-site entry of a linear callee. `stack` is the caller's guest
/// stack pointer. The placement serves the call on the lane body, the host
/// kernel that agrees with the callee or the NPU.
unsafe extern "C" fn linear_call(
    file: *mut u64,
    memory: *mut u8,
    context: *const LinearContext,
    stack: u64,
) -> u64 {
    let declined =
        polytime_machine_host::NativeMachine::default().status_declined;
    if file.is_null() || memory.is_null() || context.is_null() {
        return declined;
    }
    let context = unsafe { &*context };
    let execution = &context.execution;
    let capacity = execution.capacity;
    let callee = context.callee;
    if execution.started.fetch_add(1, Ordering::Relaxed) == 0 && execution.wait
    {
        ::wasm_direct_core::tracing::info!(
            "Polytime linear calls wait for the deployment (POLYTIME_NPU_WAIT)"
        );
    }
    if execution.wait {
        execution.await_deployment();
    }
    // The NPU program and the lane body serve a linear call; host kernels
    // belong to the host machine.
    let (operand, host) = (None, false);
    let npu = execution.serves(callee);
    let arguments =
        unsafe { core::slice::from_raw_parts(file, ARGUMENTS) }.to_vec();
    let (address, window) =
        (memory.expose_provenance().to_u64(), capacity.to_u64());
    execution.settle(callee, &arguments, address, window);
    let choice = match execution.placement.lock() {
        Ok(mut placement) => {
            placement.choose(callee, operand, host, npu, || {
                execution.pending(callee, &arguments, address, window)
            })
        }
        Err(_) if npu => Choice::Npu,
        Err(_) => Choice::Lane,
    };
    let answer = serve(
        execution, choice, callee, operand, file, memory, capacity, stack,
    );
    execution.count_reads(callee, &arguments, window);
    answer
}

/// Serve one placed call of `callee`: the lane body (the host machine's
/// declined status), the host kernel or the NPU.
#[allow(clippy::too_many_arguments)]
fn serve(
    execution: &LinearExecution,
    choice: Choice,
    callee: u32,
    operand: Option<u64>,
    file: *mut u64,
    memory: *mut u8,
    capacity: usize,
    stack: u64,
) -> u64 {
    let host = polytime_machine_host::NativeMachine::default();
    let declined = host.status_declined;
    match choice {
        Choice::Lane | Choice::Host => declined,
        Choice::Npu => {
            let result = std::panic::catch_unwind(
                std::panic::AssertUnwindSafe(|| unsafe {
                    execution.call(
                        callee,
                        file,
                        memory,
                        capacity.to_u64(),
                        stack,
                    )
                }),
            );
            match result {
                Ok(Ok(Some(call))) => {
                    if let Ok(mut placement) = execution.placement.lock() {
                        placement.device_ran(callee, operand, call);
                    }
                    u64::from(host.status_returned)
                }
                Ok(Ok(None)) => declined,
                Ok(Err(error)) => {
                    execution.phase.store(CPU_ONLY, Ordering::Release);
                    ::wasm_direct_core::tracing::warn!(
                        "Polytime linear call of callee {callee}: {error}; \
                         linear callees keep their CPU bodies"
                    );
                    declined
                }
                Err(_) => {
                    execution.phase.store(CPU_ONLY, Ordering::Release);
                    ::wasm_direct_core::tracing::warn!(
                        "Polytime linear call of callee {callee} panicked; \
                         linear callees keep their CPU bodies"
                    );
                    declined
                }
            }
        }
    }
}
