//! Linear-class offload: hinted callees whose closures run over the whole
//! guest linear block of a 32-bit image at the addresses the CPU uses
//! (`polytime_fxb_compiler::linear`).
//!
//! - Start: [`open`] binds every call site and starts the deployment at
//!   once, since the lowering reads the image alone: one compile (cached by
//!   the image's sha256, the heap end and the lowering options), a device
//!   (`POLYTIME_NPU=device`, the default, or `emulate`), the text, the page
//!   log and the launcher. Until it serves, every call runs its CPU body;
//!   `POLYTIME_NPU_WAIT=1` holds each call until the deployment serves.
//! - Coherence: the device block mirrors the guest memory. The first call
//!   uploads every present page; each later call uploads the page runs any
//!   write reached since (userfaultfd write protection, `WriteWatch`). The
//!   body logs every granule it writes; after it returns those granules come
//!   back at once, minus the span below the caller's guest stack pointer
//!   (frames the call left dead), and pages a host operation of the current
//!   work names merge byte by byte with what the host wrote meanwhile.
//!   Every written byte reaches the host by the end of its call.
//! - Admission: the first call of each callee runs on the device, and the
//!   PolyASM interpreter ([`program::LinearReference`]) runs the same call
//!   over a copy of the pre-call guest memory. Equal bytes on every byte
//!   either side wrote (outside the dead span) and an equal answer admit the
//!   callee, and the device result answers the call; else the callee keeps
//!   its CPU body and the device block returns to the host bytes.
//! - A call whose body reaches a trap or a host service answers the CPU
//!   body: the granules it wrote return to their host bytes first, so every
//!   call stays atomic.

use alloc::{boxed::Box, format, string::String, vec, vec::Vec};
use std::{collections::{BTreeMap, BTreeSet}, sync::{Arc, Condvar, Mutex, Weak,
    atomic::{AtomicU8, AtomicU64, Ordering}}};

use polytime_fxb_compiler::linear::{self as program, LinearProgram, LinearReference, word};
use polytime_machine_npu::runtime::write_watch::WriteWatch;

use crate::object::OffloadBinding;

const DEPLOYING: u8 = 0;
const SERVING: u8 = 1;
const CPU_ONLY: u8 = 2;

const PAGE: u64 = 4096;
const GRANULE: u64 = 1 << program::PAGE_LOG_GRANULE_SHIFT;
/// The 32-bit guest address space.
const GUEST_BLOCK: u64 = 1 << 32;
/// Register file and native stack.
const LOCAL_BYTES: u64 = 8 << 20;
/// Region bytes between the guest block and the local area: a store through
/// a native address marks the granule `(address - linear) mod 2^32`, and this
/// gap puts every such granule in the middle of the guest address space,
/// far from data, heap and stack.
const LOCAL_GAP: u64 = 2 << 30;
const REGISTER_FILE_LIMIT: u64 = 64 << 10;
/// (start, bytes) pairs the launcher discards from the PE caches.
const UPLOAD_ENTRIES: u64 = 1 << 16;
/// Argument registers one call hands the device.
const ARGUMENTS: usize = 8;

/// Offsets of one device region.
#[derive(Clone, Copy, Debug)]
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
        Self { log, local, text, list, call, uploads, total }
    }
}

/// The PE a linear deployment runs on: the own driver's device or the
/// emulated PE.
pub(crate) trait LinearDevice: Send {
    fn name(&self) -> &'static str;
    /// PE virtual address of region byte 0 through the write-back alias.
    fn alias(&self) -> u64;
    /// Host uploads reach HBM past the PE caches: the launcher discards them.
    fn cached(&self) -> bool;
    fn upload(&mut self, offset: u64, bytes: &[u8]) -> Result<(), String>;
    fn download(&mut self, offset: u64, out: &mut [u8]) -> Result<(), String>;
    /// Zeros over `[offset, offset + bytes)`.
    fn zero(&mut self, offset: u64, bytes: u64) -> Result<(), String> {
        let zeros = vec![0_u8; (32 << 20).min(bytes as usize)];
        let mut done = 0;
        while done < bytes {
            let amount = (bytes - done).min(zeros.len() as u64) as usize;
            self.upload(offset + done, &zeros[..amount])?;
            done += amount as u64;
        }
        Ok(())
    }
    /// `(host, region offset, bytes)` runs to the device.
    ///
    /// # Safety
    /// Every source stays readable through the call.
    unsafe fn upload_runs(&mut self, runs: &[(*const u8, u64, u64)]) -> Result<(), String> {
        for &(host, offset, bytes) in runs {
            self.upload(offset, unsafe { core::slice::from_raw_parts(host, bytes as usize) })?;
        }
        Ok(())
    }
    /// `(host, region offset, bytes)` runs from the device.
    ///
    /// # Safety
    /// Every destination stays writable and unaliased through the call.
    unsafe fn download_runs(&mut self, runs: &[(*mut u8, u64, u64)]) -> Result<(), String> {
        for &(host, offset, bytes) in runs {
            self.download(offset, unsafe { core::slice::from_raw_parts_mut(host, bytes as usize) })?;
        }
        Ok(())
    }
    fn load_launcher(&mut self, launcher: &[u8]) -> Result<(), String>;
    /// Runs the launcher with `words` to its exit.
    fn launch(&mut self, words: &[u64]) -> Result<(), String>;
}

impl LinearDevice for polytime_machine_npu::runtime::linear::LinearResident {
    fn name(&self) -> &'static str { "device" }
    fn alias(&self) -> u64 {
        self.region_base() + polytime_machine_npu::runtime::pe_bootstrap::HBM_WRITE_BACK_ALIAS
    }
    fn cached(&self) -> bool { true }
    fn upload(&mut self, offset: u64, bytes: &[u8]) -> Result<(), String> {
        polytime_machine_npu::runtime::linear::LinearResident::upload(self, offset, bytes)
            .map_err(|error| format!("upload {offset:#x}+{:#x}: {error}", bytes.len()))
    }
    fn download(&mut self, offset: u64, out: &mut [u8]) -> Result<(), String> {
        polytime_machine_npu::runtime::linear::LinearResident::download(self, offset, out)
            .map_err(|error| format!("download {offset:#x}+{:#x}: {error}", out.len()))
    }
    fn zero(&mut self, offset: u64, bytes: u64) -> Result<(), String> {
        polytime_machine_npu::runtime::linear::LinearResident::zero(self, offset, bytes)
            .map_err(|error| format!("zero {offset:#x}+{bytes:#x}: {error}"))
    }
    unsafe fn upload_runs(&mut self, runs: &[(*const u8, u64, u64)]) -> Result<(), String> {
        unsafe { polytime_machine_npu::runtime::linear::LinearResident::upload_runs(self, runs) }
            .map_err(|error| format!("upload of {} runs: {error}", runs.len()))
    }
    unsafe fn download_runs(&mut self, runs: &[(*mut u8, u64, u64)]) -> Result<(), String> {
        unsafe { polytime_machine_npu::runtime::linear::LinearResident::download_runs(self, runs) }
            .map_err(|error| format!("download of {} runs: {error}", runs.len()))
    }
    fn load_launcher(&mut self, launcher: &[u8]) -> Result<(), String> {
        polytime_machine_npu::runtime::linear::LinearResident::load_launcher(self, launcher)
            .map_err(|error| format!("launcher load: {error}"))
    }
    fn launch(&mut self, words: &[u64]) -> Result<(), String> {
        self.call(words).map_err(|error| format!("launcher run: {error}"))
    }
}

/// The emulated PE: flat memory, so the launcher's cache maintenance stays
/// off.
#[cfg(feature = "npu-emulate")]
struct Emulated {
    pe: polytime_pe_emulate::PeEmulator,
    launcher: Vec<u8>,
}

// The engine runs on one thread at a time, behind the state lock.
#[cfg(feature = "npu-emulate")]
unsafe impl Send for Emulated {}

#[cfg(feature = "npu-emulate")]
impl LinearDevice for Emulated {
    fn name(&self) -> &'static str { "emulate" }
    fn alias(&self) -> u64 { polytime_pe_emulate::HBM_ALIAS }
    fn cached(&self) -> bool { false }
    fn upload(&mut self, offset: u64, bytes: &[u8]) -> Result<(), String> {
        self.pe.write(polytime_pe_emulate::HBM_BASE + offset, bytes)
    }
    fn download(&mut self, offset: u64, out: &mut [u8]) -> Result<(), String> {
        self.pe.read(polytime_pe_emulate::HBM_BASE + offset, out)
    }
    fn zero(&mut self, offset: u64, bytes: u64) -> Result<(), String> {
        let zeros = vec![0_u8; (1 << 20).min(bytes as usize)];
        let mut done = 0;
        while done < bytes {
            let amount = (bytes - done).min(zeros.len() as u64) as usize;
            self.upload(offset + done, &zeros[..amount])?;
            done += amount as u64;
        }
        Ok(())
    }
    fn load_launcher(&mut self, launcher: &[u8]) -> Result<(), String> {
        self.launcher = launcher.to_vec();
        Ok(())
    }
    fn launch(&mut self, words: &[u64]) -> Result<(), String> {
        let exit = self.pe.launch(&self.launcher, 0, words, 0)?;
        if exit.reason == "exit" { return Ok(()); }
        Err(format!("emulated PE stops: {} at pc {:#x}, data address {:#x}, after {} instructions", exit.reason,
            exit.pc, exit.fault_address, exit.instructions))
    }
}

/// Opens the PE `POLYTIME_NPU` selects for a region of `bytes`.
fn open_device(bytes: u64) -> Result<Box<dyn LinearDevice>, String> {
    let selected = std::env::var("POLYTIME_NPU").unwrap_or_else(|_| String::from("device"));
    match selected.as_str() {
        "device" => polytime_machine_npu::runtime::linear::LinearResident::open(bytes, 60_000)
            .map(|resident| Box::new(resident) as Box<dyn LinearDevice>)
            .map_err(|error| format!("RNGD device: {error}")),
        #[cfg(feature = "npu-emulate")]
        "emulate" => polytime_pe_emulate::PeEmulator::with_hooks(bytes,
            polytime_pe_emulate::Hooks { device: false, alias: false })
            .map(|pe| Box::new(Emulated { pe, launcher: Vec::new() }) as Box<dyn LinearDevice>),
        #[cfg(not(feature = "npu-emulate"))]
        "emulate" => Err(String::from("POLYTIME_NPU=emulate requires the npu-emulate build feature")),
        other => Err(format!("POLYTIME_NPU={other} names neither device nor emulate")),
    }
}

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
        words[word::REGISTER_BYTES] = self.program.register_file_bytes.next_multiple_of(16);
        words[word::STACK_TOP] = alias + layout.local + LOCAL_BYTES;
        words[word::LOG] = alias + layout.log;
        words[word::LIST] = alias + layout.list;
        words[word::CALL_BLOCK] = alias + layout.call;
        words[word::FLAGS] = if self.device.cached() { program::FLAG_CLEAN_WRITTEN } else { 0 };
        words[word::UPLOADS] = alias + layout.uploads;
        words[word::STACK_POINTER] = stack;
        words[word::ARGC] = arguments.len() as u64;
        words.extend_from_slice(arguments);
        words
    }

    /// One launch after the host wrote `discards` (region offset, bytes):
    /// `Ok(Err(..))` names a PE fault, else (status, R0, written granules).
    fn run(&mut self, words: &mut [u64], discards: &[(u64, u64)], capacity: u64)
        -> Result<Result<(u64, u64, Vec<u32>), String>, String>
    {
        let (alias, layout) = (self.device.alias(), self.layout);
        if self.device.cached() && !discards.is_empty() {
            let mut ranges = discards.to_vec();
            ranges.sort_unstable();
            let coarse = ranges.len() as u64 > UPLOAD_ENTRIES;
            let mut merged: Vec<(u64, u64)> = Vec::new();
            for (start, bytes) in ranges {
                let (start, end) = if coarse { (start & !(GRANULE - 1), (start + bytes).next_multiple_of(GRANULE)) }
                    else { (start, start + bytes) };
                match merged.last_mut() {
                    Some(last) if last.1 >= start => last.1 = last.1.max(end),
                    _ => merged.push((start, end)),
                }
            }
            if merged.len() as u64 > UPLOAD_ENTRIES {
                return Err(format!("{} upload ranges exceed the list", merged.len()));
            }
            let list = merged.iter().flat_map(|&(start, end)| [alias + start, end - start])
                .flat_map(u64::to_le_bytes).collect::<Vec<_>>();
            self.device.upload(layout.uploads, &list)?;
            words[word::FLAGS] |= program::FLAG_DISCARD_UPLOADS;
            words[word::UPLOAD_COUNT] = merged.len() as u64;
        }
        if let Err(error) = self.device.launch(words) { return Ok(Err(error)); }
        let mut block = [0_u8; program::CALL_BLOCK_BYTES];
        self.device.download(layout.call, &mut block)?;
        let field = |at: usize| u64::from_le_bytes(block[at * 8..at * 8 + 8].try_into().unwrap_or([0; 8]));
        let (status, answer, count) = (field(0), field(1), field(3));
        let mut list = vec![0_u8; count as usize * 4];
        self.device.download(layout.list, &mut list)?;
        let granules = list.chunks_exact(4).map(|bytes| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
            .filter(|&granule| u64::from(granule) * GRANULE < capacity).collect::<Vec<_>>();
        Ok(Ok((status, answer, granules)))
    }

    /// Device bytes of whole `granules`, clipped to the guest window.
    fn granule_bytes(&mut self, granules: &[u32], capacity: u64) -> Result<Vec<u8>, String> {
        let mut bytes = vec![0_u8; granules.len() * GRANULE as usize];
        let transfers = granules.iter().zip(bytes.chunks_mut(GRANULE as usize)).map(|(&granule, out)| {
            let start = u64::from(granule) * GRANULE;
            (out.as_mut_ptr(), start, (start + GRANULE).min(capacity) - start)
        }).collect::<Vec<_>>();
        unsafe { self.device.download_runs(&transfers) }?;
        Ok(bytes)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Admission { Admitted, Refused }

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
    /// Granules the device block may hold nonzero bytes of.
    touched: BTreeSet<u32>,
    admitted: BTreeMap<u32, Admission>,
    /// The interpreter the admissions hold device runs to.
    reference: Option<LinearReference>,
    /// Region ranges (offset, bytes) the host wrote outside a sync: the next
    /// launch discards them from the PE caches.
    stale: Vec<(u64, u64)>,
    counters: Counters,
}

pub(crate) struct LinearExecution {
    poly: Vec<u8>,
    callees: Vec<u32>,
    names: BTreeMap<u32, String>,
    heap_end: u64,
    phase: AtomicU8,
    wait: bool,
    deployed: (Mutex<bool>, Condvar),
    state: Mutex<State>,
    /// Page-aligned guest host ranges the host operations of the current
    /// work read or write in place.
    host_ranges: Mutex<Vec<(u64, u64)>>,
    /// Host address of the guest window the device block mirrors.
    base: AtomicU64,
    started: AtomicU64,
}

struct LinearContext {
    execution: Arc<LinearExecution>,
    callee: u32,
}

/// The linear callees of one image: bindings and the execution behind them.
pub(crate) struct LinearModule {
    _contexts: Vec<Box<LinearContext>>,
    bindings: Vec<OffloadBinding>,
    execution: Arc<LinearExecution>,
}

static REGISTERED: Mutex<Vec<Weak<LinearExecution>>> = Mutex::new(Vec::new());

/// Binds the call sites of `callees` and starts their deployment.
pub(crate) fn open(poly: &[u8], image: &polytime::RuntimeImage,
    callees: &[polytime_fxb_compiler::hinted::HintedCallee]) -> Result<LinearModule, String>
{
    let heap_end = polytime_core::geometry::stack_base_for(image.pointer_width())
        .ok_or("the linear class needs the guest stack geometry")?;
    let execution = Arc::new(LinearExecution {
        poly: poly.to_vec(), callees: callees.iter().map(|callee| callee.record).collect(),
        names: callees.iter().map(|callee| (callee.record, callee.entry.clone())).collect(), heap_end,
        phase: AtomicU8::new(DEPLOYING), wait: std::env::var_os("POLYTIME_NPU_WAIT").is_some_and(|value| value != "0"),
        deployed: (Mutex::new(false), Condvar::new()), state: Mutex::new(State::default()),
        host_ranges: Mutex::new(Vec::new()), base: AtomicU64::new(0), started: AtomicU64::new(0),
    });
    if let Ok(mut registered) = REGISTERED.lock() {
        registered.retain(|held| held.strong_count() > 0);
        registered.push(Arc::downgrade(&execution));
    }
    let mut contexts = Vec::new();
    let mut bindings = Vec::new();
    for callee in callees {
        for site in &callee.sites {
            let context = Box::new(LinearContext { execution: execution.clone(), callee: callee.record });
            bindings.push(OffloadBinding {
                caller_record: site.caller_record, call_pc: site.call_pc, callee_record: site.callee_record,
                entry: linear_call as *const () as usize as u64,
                context: (&*context as *const LinearContext) as usize as u64,
                host_access_entry: 0, host_access_pages: 0, host_access_base: 0, host_access_page_count: 0,
                linear: true,
            });
            contexts.push(context);
        }
        std::eprintln!("Polytime linear callee {} ({}) binds {} call sites", callee.record, callee.entry,
            callee.sites.len());
    }
    let deploying = execution.clone();
    std::thread::Builder::new().name("polytime-npu-linear".into())
        .spawn(move || deploying.deploy())
        .map_err(|error| format!("linear deployment thread: {error}"))?;
    Ok(LinearModule { _contexts: contexts, bindings, execution })
}

/// Record the guest ranges one host operation reads or writes in place:
/// device results merge with what such an operation writes meanwhile.
pub(crate) fn note_host_call(id: polyasm_format::syscall::Id, args: &[u64], memory: *mut u8) {
    let Ok(registered) = REGISTERED.lock() else { return };
    for execution in registered.iter().filter_map(Weak::upgrade) {
        if execution.base.load(Ordering::Acquire) != memory as u64 { continue; }
        let Some(ranges) = super::host_call_ranges(id, args) else { continue };
        let Ok(mut held) = execution.host_ranges.lock() else { continue };
        for (offset, bytes) in ranges.into_iter().filter(|&(_, bytes)| bytes != 0) {
            let start = (memory as u64).wrapping_add(offset);
            super::merge_range(&mut held, (start & !(PAGE - 1),
                start.saturating_add(bytes).saturating_add(PAGE - 1) & !(PAGE - 1)));
        }
    }
}

impl LinearModule {
    pub fn bindings(&self) -> &[OffloadBinding] { &self.bindings }

    /// The guest answered one work: its host operations have finished.
    pub fn answered(&self) {
        if let Ok(mut ranges) = self.execution.host_ranges.lock() { ranges.clear(); }
    }

    /// A guest work ends: the next call mirrors its memory whole again.
    pub fn release_guest_memory(&self) {
        self.execution.base.store(0, Ordering::Release);
        if let Ok(mut state) = self.execution.state.lock() {
            state.base = 0;
            state.bytes = 0;
            state.watch = None;
        }
    }
}

/// Runs of the pages of `[base, base + bytes)` that hold bytes: present or
/// swapped out (`/proc/self/pagemap` bits 63 and 62).
fn present_runs(base: u64, bytes: u64) -> Result<Vec<(u64, u64)>, String> {
    use std::os::unix::fs::FileExt;
    const BATCH: u64 = 1 << 16;
    let pagemap = std::fs::File::open("/proc/self/pagemap").map_err(|error| format!("pagemap: {error}"))?;
    let pages = bytes.div_ceil(PAGE);
    let mut entries = vec![0_u8; 8 * BATCH as usize];
    let mut runs: Vec<(u64, u64)> = Vec::new();
    let mut page = 0;
    while page < pages {
        let count = (pages - page).min(BATCH);
        let read = &mut entries[..count as usize * 8];
        pagemap.read_exact_at(read, (base / PAGE + page) * 8).map_err(|error| format!("pagemap: {error}"))?;
        for (index, entry) in read.chunks_exact(8).enumerate() {
            let value = u64::from_le_bytes([entry[0], entry[1], entry[2], entry[3], entry[4], entry[5], entry[6],
                entry[7]]);
            if value >> 62 == 0 { continue; }
            let start = base + (page + index as u64) * PAGE;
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
    (start / GRANULE) as u32..=((end.max(start + 1) - 1) / GRANULE) as u32
}

/// `[start, end)` minus `[cut_start, cut_end)`: up to two pieces.
fn without(start: u64, end: u64, (cut_start, cut_end): (u64, u64)) -> impl Iterator<Item = (u64, u64)> {
    let below = (start, end.min(cut_start));
    let above = (start.max(cut_end), end);
    [below, above].into_iter().filter(|(from, to)| from < to)
}

impl LinearExecution {
    fn deploy(self: Arc<Self>) {
        let started = std::time::Instant::now();
        match self.deployment() {
            Ok(name) => {
                self.phase.store(SERVING, Ordering::Release);
                std::eprintln!("Polytime linear deployment serves {} callees on the {name} PE after {:.1} s",
                    self.callees.len(), started.elapsed().as_secs_f64());
            }
            Err(reason) => {
                self.phase.store(CPU_ONLY, Ordering::Release);
                std::eprintln!("Polytime linear deployment: {reason}; linear callees keep their CPU bodies");
            }
        }
        let (lock, ready) = &self.deployed;
        if let Ok(mut done) = lock.lock() { *done = true; }
        ready.notify_all();
    }

    fn deployment(&self) -> Result<&'static str, String> {
        let compiled = std::time::Instant::now();
        let program = super::cache::prepare_linear(&self.poly, &self.callees, self.heap_end)?;
        std::eprintln!("Polytime linear program: {} callees, text {} bytes, register file {} bytes, guest frames \
            {} bytes, native stack {}, {} host stubs, in {:.1} s", program.entries.len(), program.text.len(),
            program.register_file_bytes, program.frame_bytes, match program.native_stack_bytes {
                0 => String::from("dynamic"), bytes => format!("{bytes} bytes") },
            program.host_stubs.len(), compiled.elapsed().as_secs_f64());
        if program.register_file_bytes > REGISTER_FILE_LIMIT || program.native_stack_bytes
            > LOCAL_BYTES - REGISTER_FILE_LIMIT {
            return Err(format!("register file {} bytes and native stack {} bytes exceed the local reserve",
                program.register_file_bytes, program.native_stack_bytes));
        }
        let reference = LinearReference::new(&self.poly, self.heap_end)?;
        let layout = Layout::new(program.text.len() as u64);
        let opened = std::time::Instant::now();
        let mut device = open_device(layout.total)?;
        if device.cached() { device.zero(0, GUEST_BLOCK)?; }
        device.upload(layout.text, &program.text)?;
        device.upload(layout.log, &vec![0xff; program::PAGE_LOG_BYTES as usize])?;
        device.load_launcher(&program::launcher_bytes())?;
        let name = device.name();
        std::eprintln!("Polytime linear {name} PE holds a region of {} bytes after {:.1} s", layout.total,
            opened.elapsed().as_secs_f64());
        let mut state = self.state.lock().map_err(|_| "linear state lock")?;
        state.loaded = Some(Loaded { device, layout, program, fresh_text: true });
        state.reference = Some(reference);
        Ok(name)
    }

    fn await_deployment(&self) {
        if self.phase.load(Ordering::Acquire) != DEPLOYING { return; }
        let (lock, ready) = &self.deployed;
        let Ok(mut done) = lock.lock() else { return };
        while !*done {
            done = match ready.wait(done) { Ok(done) => done, Err(_) => return };
        }
    }

    /// Mirror the guest window: whole on a new window, else the page runs
    /// any write reached since the previous call. Answers the uploaded runs.
    fn sync(&self, state: &mut State, memory: u64, capacity: u64) -> Result<Vec<(u64, u64)>, String> {
        let runs = if state.base != memory || state.bytes != capacity || state.watch.is_none() {
            let stale = core::mem::take(&mut state.touched);
            let loaded = state.loaded.as_mut().ok_or("linear program")?;
            let mut first = None;
            for granule in stale.iter().copied().chain([u32::MAX]) {
                match first {
                    Some((from, to)) if granule == to + 1 => first = Some((from, granule)),
                    Some((from, to)) => {
                        let start = u64::from(from) * GRANULE;
                        loaded.device.zero(start, (u64::from(to) + 1) * GRANULE - start)?;
                        state.stale.push((start, (u64::from(to) + 1) * GRANULE - start));
                        first = (granule != u32::MAX).then_some((granule, granule));
                    }
                    None => first = (granule != u32::MAX).then_some((granule, granule)),
                }
            }
            state.watch = None;
            // Present pages first: write-protection markers read as swapped
            // pages in the page map.
            let present = present_runs(memory, capacity)?;
            let watch = WriteWatch::open().map_err(|error| format!("write watch: {error}"))?;
            watch.watch_range(memory, memory + capacity).map_err(|error| format!("write watch range: {error}"))?;
            state.watch = Some(watch);
            state.base = memory;
            state.bytes = capacity;
            self.base.store(memory, Ordering::Release);
            present
        } else {
            state.watch.as_ref().ok_or("write watch")?.take_written_runs(memory, memory + capacity)
                .map_err(|error| format!("write scan: {error}"))?
        };
        let runs = runs.into_iter().filter_map(|(start, end)| {
            let (start, end) = (start.max(memory), end.min(memory + capacity));
            (start < end).then_some((start - memory, end - memory))
        }).collect::<Vec<_>>();
        if runs.is_empty() { return Ok(runs); }
        let loaded = state.loaded.as_mut().ok_or("linear program")?;
        let transfers = runs.iter().map(|&(start, end)| ((memory + start) as *const u8, start, end - start))
            .collect::<Vec<_>>();
        unsafe { loaded.device.upload_runs(&transfers) }?;
        for &(start, end) in &runs {
            state.counters.uploaded += end - start;
            state.touched.extend(granules(start, end));
        }
        Ok(runs)
    }

    /// Return the device block's `granules` to the host bytes.
    fn restore(&self, state: &mut State, granules: &[u32], memory: u64, capacity: u64) -> Result<(), String> {
        let loaded = state.loaded.as_mut().ok_or("linear program")?;
        let transfers = granules.iter().filter_map(|&granule| {
            let start = u64::from(granule) * GRANULE;
            let end = (start + GRANULE).min(capacity);
            (start < end).then(|| ((memory + start) as *const u8, start, end - start))
        }).collect::<Vec<_>>();
        unsafe { loaded.device.upload_runs(&transfers) }?;
        state.stale.extend(transfers.iter().map(|&(_, start, bytes)| (start, bytes)));
        Ok(())
    }

    /// One served or admitted call of `callee`: `Ok(true)` when the device
    /// answered it, `Ok(false)` when its CPU body runs.
    unsafe fn call(&self, callee: u32, file: *mut u64, memory: *mut u8, capacity: u64, stack: u64)
        -> Result<bool, String>
    {
        let mut guard = self.state.lock().map_err(|_| "linear state lock")?;
        let state = &mut *guard;
        let memory = memory as u64;
        let admission = state.admitted.get(&callee).copied();
        if admission == Some(Admission::Refused) { return Ok(false); }
        let Some(frame_bytes) = state.loaded.as_ref().map(|loaded| loaded.program.frame_bytes) else {
            return Ok(false);
        };
        if stack > capacity || stack < self.heap_end.saturating_add(frame_bytes) {
            state.counters.declined += 1;
            return Ok(false);
        }
        let mut uploaded = self.sync(state, memory, capacity)?;
        if admission.is_none() {
            // The reference reads the host's dead frames: the device holds
            // the same bytes there.
            let frames = (stack.saturating_sub(frame_bytes).max(self.heap_end), stack);
            let loaded = state.loaded.as_mut().ok_or("linear program")?;
            unsafe { loaded.device.upload_runs(&[((memory + frames.0) as *const u8, frames.0, frames.1 - frames.0)]) }?;
            state.touched.extend(granules(frames.0, frames.1));
            uploaded.push(frames);
        }
        // Host operations in flight may write their pages while the device
        // runs: keep what they held at launch.
        let snapshot = self.host_ranges.lock().map(|ranges| ranges.iter().filter_map(|&(start, end)| {
            let (start, end) = (start.max(memory), end.min(memory + capacity));
            (start < end).then(|| (start - memory, unsafe {
                core::slice::from_raw_parts((start) as *const u8, (end - start) as usize) }.to_vec()))
        }).collect::<Vec<_>>()).unwrap_or_default();
        let arguments = unsafe { core::slice::from_raw_parts(file, ARGUMENTS) }.to_vec();
        let started = std::time::Instant::now();
        let loaded = state.loaded.as_mut().ok_or("linear program")?;
        let entry = loaded.program.entry(callee).ok_or("linear callee entry")?;
        let words = loaded.words(entry, stack, &arguments);
        let mut first = words.clone();
        if loaded.fresh_text { first[word::FLAGS] |= program::FLAG_IC_IALLU; }
        let mut discards = uploaded.iter().map(|&(start, end)| (start, end - start)).collect::<Vec<_>>();
        discards.append(&mut state.stale);
        let loaded = state.loaded.as_mut().ok_or("linear program")?;
        let ran = loaded.run(&mut first, &discards, capacity)?;
        loaded.fresh_text = false;
        let (status, answer, granules) = match ran {
            Ok(ran) => ran,
            Err(error) => {
                // The device state is unknown past a PE fault: the callee
                // keeps its CPU body and the next call mirrors anew.
                state.admitted.insert(callee, Admission::Refused);
                state.base = 0;
                std::eprintln!("Polytime linear callee {callee} ({}): {error}; it keeps its CPU body",
                    self.names.get(&callee).map_or("", String::as_str));
                return Ok(false);
            }
        };
        state.counters.device_nanos += started.elapsed().as_nanos() as u64;
        state.touched.extend(granules.iter().copied());
        if status != 0 {
            // A trap or a host service: the host bytes stand for the call.
            state.counters.traps += 1;
            self.restore(state, &granules, memory, capacity)?;
            if state.counters.traps.is_power_of_two() {
                std::eprintln!("Polytime linear callee {callee} traps on the device (status {status}, R0 {answer:#x}); \
                    {} traps, the CPU body answers", state.counters.traps);
            }
            return Ok(false);
        }
        if admission.is_none() && !self.admit(state, callee, &arguments, (answer, &granules), memory, capacity, stack)? {
            return Ok(false);
        }
        // Served: the written bytes outside the dead frames come back.
        let dead = (self.heap_end, stack);
        let pieces = granules.iter().flat_map(|&granule| {
            let start = u64::from(granule) * GRANULE;
            without(start, (start + GRANULE).min(capacity), dead)
        }).collect::<Vec<_>>();
        let total = pieces.iter().map(|(start, end)| end - start).sum::<u64>();
        let mut bytes = vec![0_u8; total as usize];
        {
            let loaded = state.loaded.as_mut().ok_or("linear program")?;
            let mut at = 0_usize;
            let transfers = pieces.iter().map(|&(start, end)| {
                let length = (end - start) as usize;
                let out = unsafe { bytes.as_mut_ptr().add(at) };
                at += length;
                (out, start, end - start)
            }).collect::<Vec<_>>();
            unsafe { loaded.device.download_runs(&transfers) }?;
        }
        state.counters.downloaded += total;
        let mut at = 0_usize;
        for &(start, end) in &pieces {
            let length = (end - start) as usize;
            let device = &mut bytes[at..at + length];
            for (origin, held) in &snapshot {
                let (from, to) = (start.max(*origin), end.min(origin + held.len() as u64));
                for offset in from..to {
                    let index = (offset - start) as usize;
                    if device[index] == held[(offset - origin) as usize] {
                        device[index] = unsafe { *((memory + offset) as *const u8) };
                    }
                }
            }
            // Only bytes that differ reach the guest: read-only pages and
            // pages a native-address store marked stay as they are.
            let host = unsafe { core::slice::from_raw_parts_mut((memory + start) as *mut u8, length) };
            for (held, came) in host.chunks_mut(64).zip(device.chunks(64)) {
                if held != came { held.copy_from_slice(came); }
            }
            at += length;
        }
        // The bytes just written mirror the device already.
        if let Some(watch) = state.watch.as_ref() {
            for &(start, end) in &pieces {
                watch.take_written_runs((memory + start) & !(PAGE - 1), (memory + end).next_multiple_of(PAGE))
                    .map_err(|error| format!("write scan: {error}"))?;
            }
        }
        unsafe { *file = answer; }
        state.counters.served += 1;
        let counters = &mut state.counters;
        if counters.served.is_power_of_two() && counters.served != counters.reported {
            counters.reported = counters.served;
            std::eprintln!("Polytime linear: {} device calls in {:.3} s on the device side, {} bytes up, {} bytes \
                down, {} traps, {} declined", counters.served, counters.device_nanos as f64 / 1e9, counters.uploaded,
                counters.downloaded, counters.traps, counters.declined);
        }
        Ok(true)
    }

    /// The first call of `callee` ran on the device with `answer` and
    /// `written` granules: the interpreter runs it over a copy of the
    /// pre-call guest memory. `Ok(true)` admits the callee and keeps the
    /// device result for this call; `Ok(false)` restores the device block,
    /// and the CPU body answers.
    #[allow(clippy::too_many_arguments)]
    fn admit(&self, state: &mut State, callee: u32, arguments: &[u64], (answer, written): (u64, &[u32]),
        memory: u64, capacity: u64, stack: u64) -> Result<bool, String>
    {
        let name = self.names.get(&callee).map_or("", String::as_str);
        let started = std::time::Instant::now();
        let mut replica = super::classes::GuestMemory::new(capacity as usize)?;
        let reference = state.reference.as_ref().ok_or("linear reference")?;
        let called = unsafe { reference.call(callee, replica.base, memory as *const u8, capacity, arguments, stack) };
        let host = |offset: u64| unsafe { *((memory + offset) as *const u8) };
        let dead = (self.heap_end, stack);
        let mut differing = Vec::new();
        let called = called.inspect_err(|error|
            std::eprintln!("Polytime linear admission of callee {callee} ({name}): {error}")).ok();
        let reference_answer = called.as_ref().map(|call| call.answer);
        let pages = called.as_ref().map_or(&[][..], |call| &call.pages[..]);
        // The copy holds the pages the reference touched; every other byte
        // reads as the host's.
        let expected = |replica: &mut super::classes::GuestMemory, offset: u64| match &called {
            Some(call) if call.copied(offset / PAGE) => replica.bytes(offset, 1)[0],
            _ => host(offset),
        };
        let loaded = state.loaded.as_mut().ok_or("linear program")?;
        let device_bytes = loaded.granule_bytes(written, capacity)?;
        if reference_answer.is_some() {
            for (ordinal, &granule) in written.iter().enumerate() {
                let start = u64::from(granule) * GRANULE;
                for (from, to) in without(start, (start + GRANULE).min(capacity), dead) {
                    for offset in from..to {
                        let got = device_bytes[ordinal * GRANULE as usize + (offset - start) as usize];
                        let want = expected(&mut replica, offset);
                        if got != want { differing.push((offset, got, want)); }
                    }
                }
            }
            for page in pages.iter().map(|&page| page * PAGE)
                .filter(|&page| page < capacity && written.binary_search(&((page / GRANULE) as u32)).is_err())
            {
                for (from, to) in without(page, (page + PAGE).min(capacity), dead) {
                    let held = replica.bytes(from, (to - from) as usize);
                    for (index, &want) in held.iter().enumerate() {
                        let offset = from + index as u64;
                        if host(offset) != want { differing.push((offset, host(offset), want)); }
                    }
                }
            }
        }
        if reference_answer == Some(answer) && differing.is_empty() {
            state.admitted.insert(callee, Admission::Admitted);
            std::eprintln!("Polytime linear callee {callee} ({name}) is admitted: the device and the PolyASM \
                interpreter leave equal bytes over {} written granules and {} written pages, answer {answer:#x}, \
                reference in {:.2} s", written.len(), pages.len(), started.elapsed().as_secs_f64());
            return Ok(true);
        }
        state.admitted.insert(callee, Admission::Refused);
        if !differing.is_empty() {
            std::eprintln!("Polytime linear admission of callee {callee}: {} bytes differ (offset, device, \
                interpreter), first {:x?}", differing.len(), &differing[..differing.len().min(24)]);
        }
        // POLYTIME_NPU_DUMP=<dir> keeps the device and interpreter bytes of
        // the written granules of a refused admission.
        if let Some(directory) = std::env::var_os("POLYTIME_NPU_DUMP").map(std::path::PathBuf::from) {
            let expected = written.iter().flat_map(|&granule| {
                let start = u64::from(granule) * GRANULE;
                (start..(start + GRANULE).min(capacity)).map(|offset| expected(&mut replica, offset)).collect::<Vec<_>>()
            }).collect::<Vec<_>>();
            let granule_text = written.iter().map(|granule| format!("{granule}\n")).collect::<String>();
            let stored = std::fs::create_dir_all(&directory)
                .and_then(|()| std::fs::write(directory.join(format!("{callee}-device.bin")), &device_bytes))
                .and_then(|()| std::fs::write(directory.join(format!("{callee}-interpreter.bin")), &expected))
                .and_then(|()| std::fs::write(directory.join(format!("{callee}-granules.txt")), granule_text));
            if let Err(error) = stored { std::eprintln!("Polytime linear dump {}: {error}", directory.display()); }
        }
        match (reference_answer, differing.first()) {
            (_, Some(&(offset, device, expected))) => std::eprintln!("Polytime linear callee {callee} ({name}) keeps \
                its CPU body: guest byte {offset:#x} differs (device {device:#x}, interpreter {expected:#x})"),
            (Some(expected), None) => std::eprintln!("Polytime linear callee {callee} ({name}) keeps its CPU body: \
                answer {answer:#x} on the device, {expected:#x} in the interpreter"),
            (None, None) => std::eprintln!("Polytime linear callee {callee} ({name}) keeps its CPU body"),
        }
        self.restore(state, written, memory, capacity)?;
        Ok(false)
    }
}

/// The call-site entry of a linear callee. `stack` is the caller's guest
/// stack pointer.
unsafe extern "C" fn linear_call(file: *mut u64, memory: *mut u8, context: *const LinearContext, stack: u64)
    -> u64
{
    let options = crate::global::machine_options();
    let declined = polytime_machine_host::library::OFFLOAD_DECLINED;
    let Some(capacity) = crate::global::guest_memory_bytes() else { return declined };
    if file.is_null() || memory.is_null() || context.is_null() { return declined; }
    let context = unsafe { &*context };
    let execution = &context.execution;
    if execution.started.fetch_add(1, Ordering::Relaxed) == 0 && execution.wait {
        std::eprintln!("Polytime linear calls wait for the deployment (POLYTIME_NPU_WAIT)");
    }
    if execution.wait { execution.await_deployment(); }
    if execution.phase.load(Ordering::Acquire) != SERVING { return declined; }
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        execution.call(context.callee, file, memory, capacity as u64, stack) }));
    match result {
        Ok(Ok(true)) => u64::from(options.status_returned),
        Ok(Ok(false)) => declined,
        Ok(Err(error)) => {
            execution.phase.store(CPU_ONLY, Ordering::Release);
            std::eprintln!("Polytime linear call of callee {}: {error}; linear callees keep their CPU bodies",
                context.callee);
            declined
        }
        Err(_) => {
            execution.phase.store(CPU_ONLY, Ordering::Release);
            std::eprintln!("Polytime linear call of callee {} panicked; linear callees keep their CPU bodies",
                context.callee);
            declined
        }
    }
}
