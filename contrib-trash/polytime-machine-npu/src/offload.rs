//! Device deployment of the candidate calls of any image, derived during
//! warm-up.
//!
//! `open` binds every call site of every candidate the lift discovers
//! ([`discover`]): a callee whose closure carries raised work and passes the
//! static portability scan. A placement hint orders its candidate first. Each
//! bound call enters a resident entry with the argument registers and the
//! guest stack pointer of its call site, and runs its CPU body until the
//! deployment serves. The first warm-up work ranks the candidates by
//! inclusive CPU time ([`profile`]); a stored profile or a hint selects at
//! open. The first call of every bucket of a selected candidate (the values
//! of the words the callee uses as values) that no traced call around it
//! covers is traced over the lifted records
//! ([`crate::compiler::trace::Tracer`]) to learn the bytes each
//! argument word names, along argument registers, array words and structure
//! fields alike, and the guest bytes it reads and writes are captured for the
//! differential run. When the first guest work that traced a bucket ends,
//! the bucket plans and the profile land in `artifacts/stages` of the
//! wasm-direct-fs root ([`cache`]), and a deployment thread derives the
//! stages, compiles one device stage per callee and bucket, plans and deploys
//! the stages over the polylogy namespace ([`deploy`]), loads the device stages
//! once per plan group, runs every captured call on the device against its CPU
//! result ([`admission`]) and then serves. A call outside the served buckets
//! runs its CPU body.

use alloc::{boxed::Box, format, string::String, vec, vec::Vec};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc, Mutex, OnceLock, RwLock,
        atomic::{
            AtomicBool, AtomicPtr, AtomicU8, AtomicU32, AtomicU64, AtomicUsize,
            Ordering,
        },
    },
};

use polylogy_graph::model::to_f64;
use polytime_machine_host::library::OffloadBinding;
use wasm_direct_core::primitive::{
    Primitive, ShortPrimitive, SignedPrimitive, SplitPrimitive, U64Primitive,
    UnsignedPrimitive,
};

use crate::compiler::{
    compile::PreparedOffloads,
    lower::rngd,
    store::Origin,
    trace::{
        Entry, FileBacking, FileRegion, FileTensor, Mask, ObservedBucket,
        Path as WordPath, PortKind, Protocol, StagePlan, Tracer, bucket_key,
    },
};
use crate::runtime::resident::ResidentProgram;

mod admission;
mod backend;
mod cache;
mod classes;
mod deploy;
mod discover;
mod groups;
mod linear;
mod profile;
mod protect;

use crate::consts::offload::RETAINED_SHOWN;
use crate::consts::offload::TRACED_STEPS;
use crate::consts::offload::{
    ADMITTING, ALLOCATOR_HEADER, ANSWERED_CALLS, CALL_DATA_FAMILIES,
    CALL_DATA_WORDS, CHANGED_PAGES_BYTES, CPU_ONLY, DEPLOYING, DEVICE_CALLABLE,
    DIRECT_OUTPUT_BYTES, ENCLOSED_STOPS, FILE_PROBE_BYTES, FILE_WORDS,
    GUEST_READ_SPAN, HOT_PAGES, OBSERVE_WORKS, OBSERVING, OPENED_SLOTS,
    OUTCOME_REASON, OWN_PAGES_ALIGN, OWN_PAGES_BYTES, PLANNING, PROFILING,
    SEAL_LOG, SERVED_RECORD_ANSWERS, SERVING, SHARED_CAPTURE,
    STABLE_INPUT_BYTES, WATCH_RENEW_BYTES,
};
use crate::machine::Settings;
use protect::{Busy, CLOSED, OPEN, PAGE, PageTable, SEALED};

static SETTINGS: OnceLock<Settings> = OnceLock::new();

/// The settings of this process.
pub(crate) fn settings() -> &'static Settings {
    SETTINGS.get_or_init(Settings::default)
}

/// Publishes the settings of the first machine that opens.
pub(crate) fn publish(settings: Settings) {
    let _ = SETTINGS.set(settings);
}

/// The name a phase record carries.
fn phase_name(phase: u8) -> &'static str {
    match phase {
        OBSERVING => "observing",
        DEPLOYING => "deploying",
        SERVING => "serving",
        CPU_ONLY => "cpu",
        PROFILING => "profiling",
        PLANNING => "planning",
        ADMITTING => "admitting",
        _ => "unknown",
    }
}

/// Executions whose port callees observe warm-up: guest file reads name the
/// files a deployment maps address words to, and matter to them alone.
static OBSERVERS: AtomicUsize = AtomicUsize::new(0);

/// Executions that hold device bytes in this process at times (a published
/// deployment or a linear module): host operations gate device bytes only
/// while one does.
static DEVICES: AtomicUsize = AtomicUsize::new(0);

/// Guest file reads of the observed warm-up: disjoint guest ranges by start.
#[derive(Default)]
struct FileReads {
    regions: BTreeMap<u64, FileRegion>,
}

static FILE_READS: Mutex<FileReads> = Mutex::new(FileReads {
    regions: BTreeMap::new(),
});

/// The file each guest descriptor reads, resolved at its first read and
/// dropped at its close.
static SOURCES: Mutex<BTreeMap<i32, Option<Origin>>> =
    Mutex::new(BTreeMap::new());

/// Resolves descriptor `fd` through `/proc/self/fd`: an object of the
/// attached wasm-direct-fs root, or a host file; a table row has none.
fn resolve(fd: i32) -> Option<Origin> {
    let path = std::fs::read_link(format!("/proc/self/fd/{fd}")).ok()?;
    let text = path.to_str()?;
    match wasm_direct_fs::store::attached().map(|store| store.filesystem()) {
        Some(fs) => match fs.object_key(text) {
            Some(key) => Some(Origin::Object {
                key: String::from(key),
                offset: 0,
            }),
            None if fs.is_row(text) => None,
            None => Some(Origin::Host {
                path: path.clone(),
                offset: 0,
            }),
        },
        None => Some(Origin::Host {
            path: path.clone(),
            offset: 0,
        }),
    }
}

/// An operator row runs on this thread while an execution observes warm-up:
/// its host kernel time joins the open call that computes it.
pub(crate) fn observe_row() {
    if OBSERVERS.load(Ordering::Acquire) != 0 && profile::holds_open() {
        profile::row();
    }
}

/// Record the file range one guest `pread` places in guest memory while an
/// execution observes warm-up, by the file its descriptor reads; every
/// other guest pays one atomic load. A host call follows the return of every
/// bound call of its thread: a port-class closure holds no host call.
pub(crate) fn observe_host_call(id: polyasm_format::syscall::Id, args: &[u64]) {
    use polyasm_format::syscall::Id;
    if id == Id::PipeClose {
        if let (Some(&fd), Ok(mut sources)) = (args.get(1), SOURCES.lock()) {
            sources.remove(&fd.low_half().to_signed());
        }
        return;
    }
    if OBSERVERS.load(Ordering::Acquire) == 0 {
        return;
    }
    if profile::holds_open() {
        profile::leave_all();
    }
    if id != Id::PipePreadRaw {
        return;
    }
    let (Some(&fd), Some(&offset), Some(&guest), Some(&bytes)) =
        (args.get(1), args.get(2), args.get(3), args.get(4))
    else {
        return;
    };
    if bytes == 0 {
        return;
    }
    let fd = fd.low_half().to_signed();
    let Some(origin) = SOURCES.lock().ok().and_then(|mut sources| {
        sources.entry(fd).or_insert_with(|| resolve(fd)).clone()
    }) else {
        return;
    };
    let Ok(mut reads) = FILE_READS.lock() else {
        return;
    };
    // Regions stay disjoint, so their ends ascend with their starts: the
    // overlapped ones are the last that start below `guest + bytes`.
    let overlapped = reads
        .regions
        .range(..guest + bytes)
        .rev()
        .take_while(|(_, region)| region.guest + region.bytes > guest)
        .map(|(&start, _)| start)
        .collect::<Vec<_>>();
    for start in overlapped {
        reads.regions.remove(&start);
    }
    reads.regions.insert(
        guest,
        FileRegion {
            guest,
            bytes,
            origin: origin.at(offset),
        },
    );
}

/// Bring device bytes back on the guest range `offset..offset + bytes`
/// (every guest byte when `bytes` is `None`) of every lazy execution before
/// a host operation reads or writes it. The host and the kernel access those
/// pages in place, and the operation finishes after this call returns at
/// times, so the pages stay open and free of device records until the guest
/// answers its work. The rest stays on the device. Answers the host address
/// and length of the range in the guest memory of the last execution that
/// holds one.
pub(crate) fn gate(
    offset: u64,
    bytes: Option<u64>,
) -> Result<Option<(u64, u64)>, String> {
    if DEVICES.load(Ordering::Acquire) == 0 {
        return Ok(None);
    }
    linear::note_host_range(offset, bytes);
    let mut answered = None;
    for execution in protect::registered() {
        let base = execution.guest_base.load(Ordering::Acquire);
        if !execution.lazy || base == 0 {
            continue;
        }
        let size = execution.guest_bytes.load(Ordering::Acquire).to_u64();
        let (start, end) = match bytes {
            Some(bytes) => {
                let start = base.wrapping_add(offset);
                (
                    start & !(PAGE - 1),
                    start.saturating_add(bytes).saturating_add(PAGE - 1)
                        & !(PAGE - 1),
                )
            }
            None => (base, base + size),
        };
        answered = Some(match bytes {
            Some(bytes) => (base.wrapping_add(offset), bytes),
            None => (base, size),
        });
        if start >= end {
            continue;
        }
        if let Ok(mut shared) = execution.host_ranges.lock() {
            merge_range(&mut shared, (start, end));
        }
        // The kernel writes these pages: sealed read-only inputs on them
        // open.
        execution.unseal(bytes.map(|_| (start, end)));
        let Some(deployed) = execution.deployed.get() else {
            continue;
        };
        let _busy = Busy::enter();
        let mut dirty = execution
            .dirty
            .lock()
            .map_err(|_| "resident output state requires an available lock")?;
        if dirty.is_empty() {
            continue;
        }
        let mut resident = deployed
            .resident
            .lock()
            .map_err(|_| "resident executor requires an available lock")?;
        match bytes {
            Some(_) => execution.materialize(
                &mut dirty,
                &mut **resident,
                start,
                (end - start).to_usize_or_max(),
            )?,
            None => execution.materialize(
                &mut dirty,
                &mut **resident,
                0,
                usize::MAX,
            )?,
        }
        execution.settle(&mut dirty, &mut **resident)?;
    }
    Ok(answered)
}

/// The guest bytes a work of the image `bytes` addresses: the linear memory
/// its header names, widened to the top of the private stack window of its
/// pointer width, which is the reservation a host maps for it.
pub(crate) fn guest_capacity(
    bytes: &[u8],
    width: polyasm_format::syscall::PointerWidth,
) -> Result<usize, String> {
    let container = polytime_core::portable::container::decode(bytes)
        .map_err(|error| format!("PolyASM container: {error:?}"))?;
    polytime_core::geometry::stack_top_for(width)
        .map(|stack| container.header.memory_bytes.max(stack))
        .and_then(|bytes| usize::try_from(bytes).ok())
        .ok_or_else(|| {
            String::from("the image addresses more guest bytes than this host")
        })
}

/// Insert `[start, end)` into sorted disjoint ranges, joining those it
/// meets.
fn merge_range(ranges: &mut Vec<(u64, u64)>, (mut start, mut end): (u64, u64)) {
    if start >= end {
        return;
    }
    let first = ranges.partition_point(|&(_, stop)| stop < start);
    let mut last = first;
    while last < ranges.len() && ranges[last].0 <= end {
        start = start.min(ranges[last].0);
        end = end.max(ranges[last].1);
        last += 1;
    }
    ranges.splice(first..last, [(start, end)]);
}

/// Bind the device candidates of one image on the NPU; an image with a
/// bound call answers a module. `linear` names a lane whose call sites hand
/// every argument register and the guest stack pointer (the linear call
/// protocol). `wait` holds each work boundary until the deployment serves.
/// The call sites of `served` stay with the machine that serves them.
pub(crate) fn open(
    bytes: &[u8],
    lazy: bool,
    linear: bool,
    wait: bool,
    served: &BTreeSet<(u32, u32)>,
) -> Result<Option<OffloadModule>, String> {
    let image = crate::compiler::decode_image(bytes)?;
    let started = std::time::Instant::now();
    // A `linear` lane hands every argument register the callee reads and
    // the guest stack pointer; the host lane enters every bound call site
    // with its whole register file, the guest stack pointer among it (the
    // source call protocol). The linear class runs over either protocol.
    let lane_registers = linear;
    // A bound call site keeps its callers' frames in guest memory: after a
    // deployment of this executable served zero buckets of the image, only
    // hinted calls bind.
    let unserved = cache::read_outcome(bytes).filter(|outcome| {
        outcome.get("served").and_then(polytime_core::json::Value::as_u64) == Some(0)
            && outcome.get("executable") == Some(&cache::executable())
    });
    ::wasm_direct_core::tracing::info!(
        "Polytime instruction rows {:?}; NPU placement hint {}",
        rngd::rows::kinds(&rngd::rows::entries(
            &image,
            image.program().records(),
        )),
        crate::compiler::trace::carries_hint(
            &image,
            polyasm_format::ir::Architecture::Npu
        )
    );
    let tracer = Tracer::new(&image)?;
    let stored = cache::read_profile(bytes);
    let (inclusive, outer) =
        stored.as_ref().map(profile::stored).unwrap_or_default();
    let discovery = discover::discover(&image, &tracer, &inclusive, true)?;
    let discover::Discovery {
        candidates,
        work,
        closures,
        retained,
    } = discovery;
    ::wasm_direct_core::tracing::warn!(
        "Polytime discovery: {} candidates, {} roots whose closures repeat \
         loops keep their CPU bodies, lifted in {:.1} s{}",
        candidates.len(),
        retained.len(),
        started.elapsed().as_secs_f64(),
        if stored.is_some() {
            "; the stored warm-up profile ranks them"
        } else {
            ""
        }
    );
    for (record, reason) in retained.iter().take(RETAINED_SHOWN) {
        ::wasm_direct_core::tracing::warn!(
            "Polytime root {record} ({}) keeps its CPU body: {reason}",
            polyasm_format::ir::Program::record_name(&image, *record)
        );
    }
    // A stored profile binds the candidates it ranks and the hinted ones: a
    // bound call site costs its callers a resident entry on every call.
    let ranked = |record: u32| {
        inclusive.get(&record).is_some_and(|&nanos| {
            nanos > 0 && nanos.saturating_mul(profile::share()) >= outer
        })
    };
    let mut held = Vec::new();
    let mut ports = Vec::new();
    for (ordinal, mut candidate) in candidates.into_iter().enumerate() {
        candidate.sites.retain(|site| {
            !served.contains(&(site.caller_record, site.call_pc))
        });
        if candidate.sites.is_empty() {
            continue;
        }
        if stored.is_some() && !candidate.hinted && !ranked(candidate.record) {
            continue;
        }
        if unserved.is_some() && !candidate.hinted {
            continue;
        }
        // A linear candidate a hint or the stored profile selects binds to
        // the linear deployment; every other one takes part in the warm-up
        // profile beside the port class, and the next process binds the
        // ones the stored profile ranks.
        if candidate.class == crate::compiler::trace::CalleeClass::Linear
            && (candidate.hinted || stored.is_some())
        {
            held.push(candidate)
        } else {
            ports.push((ordinal, candidate))
        }
    }
    if let Some(outcome) = &unserved {
        ::wasm_direct_core::tracing::info!(
            "Polytime discovery: the last deployment of this executable served \
             zero buckets ({}); {} hinted candidates bind",
            outcome
                .get("reason")
                .and_then(polytime_core::json::Value::as_str)
                .unwrap_or(""),
            ports.len()
        );
    }
    let linear = (!held.is_empty())
        .then(|| linear::open(bytes, &image, &held, wait, lane_registers))
        .transpose()?;
    if ports.is_empty() && linear.is_none() {
        return Ok(None);
    }
    let heap_end =
        polytime_core::geometry::stack_base_for(image.pointer_width())
            .unwrap_or_else(|| image.memory_bytes());
    // Device bytes stay on the device behind closed guest pages; the fault
    // handler brings them back where the CPU touches them.
    let lazy = lazy
        && !ports.is_empty()
        && protect::install()
            .inspect_err(|error| {
                ::wasm_direct_core::tracing::warn!(
                    "Polytime host visibility: {error}; resident outputs come \
                     back after each call"
                );
            })
            .is_ok();
    let profile = profile::Profile::new(
        ports
            .iter()
            .map(|(_, candidate)| candidate.record)
            .collect(),
    );
    // A hint selects its candidate at open, and so does a stored profile;
    // else the first warm-up work ranks the candidates.
    for (index, (_, candidate)) in ports.iter().enumerate() {
        if candidate.hinted || ranked(candidate.record) {
            profile.selected[index].store(true, Ordering::Release);
        }
    }
    let selected = (0..ports.len()).any(|index| profile.selected(index));
    let observing = !ports.is_empty();
    // A linear candidate runs its indirect calls on the device: its closure
    // takes every record an indirect call enters, with their closures.
    let indirect = ports
        .iter()
        .map(|(ordinal, candidate)| {
            candidate.class == crate::compiler::trace::CalleeClass::Linear
                && crate::compiler::source::calls_indirect(
                    &image,
                    &closures[*ordinal],
                )
        })
        .collect::<Vec<_>>();
    let entered = if indirect.contains(&true) {
        let addressed = crate::compiler::source::addressed_records(&image)?;
        crate::compiler::source::SourcePlan::of_roots(&image, &addressed)?
            .roots()
            .iter()
            .flat_map(|root| root.reachable_records.iter().copied())
            .collect::<BTreeSet<_>>()
    } else {
        BTreeSet::new()
    };
    let closures = ports
        .iter()
        .zip(&indirect)
        .map(|((ordinal, _), &indirect)| {
            if indirect {
                closures[*ordinal]
                    .iter()
                    .copied()
                    .chain(entered.iter().copied())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect()
            } else {
                closures[*ordinal].clone()
            }
        })
        .collect::<Vec<Vec<u32>>>();
    let rows = closures
        .iter()
        .map(|closure| crate::compiler::source::computes_rows(&image, closure))
        .collect();
    let profiled = ports
        .iter()
        .map(|(_, candidate)| {
            candidate.class == crate::compiler::trace::CalleeClass::Linear
        })
        .collect();
    let execution = Arc::new(Execution {
        bytes: bytes.to_vec(),
        capacity: guest_capacity(bytes, image.pointer_width())?,
        tracer: OnceLock::from(Ok(tracer)),
        image: Arc::new(image),
        phase: AtomicU8::new(if selected { OBSERVING } else { PROFILING }),
        observed: Mutex::new(Observed::default()),
        deployed: OnceLock::new(),
        dirty: Mutex::new(Vec::new()),
        scratch: Mutex::new(BTreeMap::new()),
        meets: Mutex::new(BTreeMap::new()),
        guest_base: AtomicU64::new(0),
        guest_bytes: AtomicUsize::new(0),
        page_tables: Mutex::new(PageTables::default()),
        page_pointer: AtomicPtr::new(core::ptr::null_mut()),
        page_count: AtomicUsize::new(0),
        table: AtomicPtr::new(core::ptr::null_mut()),
        touched: Mutex::new(Vec::new()),
        opened: [const { AtomicUsize::new(0) }; OPENED_SLOTS],
        opened_count: AtomicUsize::new(0),
        host_ranges: Mutex::new(Vec::new()),
        watched: Mutex::new(BTreeMap::new()),
        hot: Mutex::new(Vec::new()),
        rides: Mutex::new(BTreeMap::new()),
        seal_epoch: AtomicU64::new(0),
        read_outputs: Mutex::new(BTreeSet::new()),
        seal_log: SealLog::new(),
        calls: AtomicU64::new(0),
        answers: AtomicU64::new(0),
        reported: Mutex::new([0; 7]),
        heap_end,
        lazy,
        wait,
        observing: AtomicBool::new(observing),
        profile,
        closures,
        rows,
        profiled,
        devices: AtomicBool::new(false),
        bound_at: started,
        phases: Mutex::new(Vec::new()),
        served: AtomicU64::new(0),
        declined: AtomicU64::new(0),
        held: (0..ports.len()).map(|_| AtomicBool::new(false)).collect(),
        served_report: Mutex::new([0; 5]),
        covered_named: Mutex::new(BTreeSet::new()),
        answered: Mutex::new(BTreeMap::new()),
        deploying: Mutex::new(None),
        leaving: AtomicBool::new(false),
    });
    execution.record_phase();
    // A linear module runs over the guest block from its first call.
    if linear.is_some() {
        execution.hold_devices();
    }
    if observing {
        OBSERVERS.fetch_add(1, Ordering::AcqRel);
    }
    if lazy && !protect::register(Arc::as_ptr(&execution)) {
        return Err("every host visibility slot holds another image".into());
    }
    let [register_entry, source_entry, access_entry] = self::entry_words();
    let mut contexts = Vec::new();
    let mut bindings = Vec::new();
    for (index, (ordinal, callee)) in ports.iter().enumerate() {
        for site in &callee.sites {
            let context = Box::new(CallContext {
                execution: execution.clone(),
                callee: callee.record,
                ordinal: index,
                protocol: callee.protocol,
                caller: site.caller_record,
            });
            bindings.push(OffloadBinding {
                caller_record: site.caller_record,
                call_pc: site.call_pc,
                callee_record: site.callee_record,
                entry: if lane_registers {
                    register_entry
                } else {
                    source_entry
                },
                context: core::ptr::from_ref::<CallContext>(&context)
                    .expose_provenance()
                    .to_u64(),
                host_access_entry: if lazy { access_entry } else { 0 },
                host_access_pages: core::ptr::from_ref(&execution.page_pointer)
                    .expose_provenance()
                    .to_u64(),
                host_access_base: core::ptr::from_ref(&execution.guest_base)
                    .expose_provenance()
                    .to_u64(),
                host_access_page_count: core::ptr::from_ref(
                    &execution.page_count,
                )
                .expose_provenance()
                .to_u64(),
                linear: lane_registers,
            });
            contexts.push(context);
        }
        ::wasm_direct_core::tracing::info!(
            "Polytime candidate {} ({}) binds {} call sites: {} protocol, \
             closure work {}{}{}",
            callee.record,
            callee.entry,
            callee.sites.len(),
            callee.protocol.name(),
            work[*ordinal],
            if callee.hinted { ", hinted" } else { "" },
            if execution.profile.selected(index) {
                ", selected at open"
            } else {
                ""
            }
        );
    }
    if !selected && observing {
        ::wasm_direct_core::tracing::info!(
            "Polytime warm-up: the first answered work with candidate calls \
             ranks the candidates"
        );
    }
    // Port bindings lead: the emitted access gates read the first binding.
    if let Some(linear) = &linear {
        bindings.extend_from_slice(linear.bindings());
    }
    Ok(Some(OffloadModule {
        _contexts: contexts,
        bindings,
        execution: Some(execution),
        linear,
    }))
}

impl ResidentExecution for ResidentProgram {
    fn invoke_and_download(
        &mut self,
        stage: usize,
        inputs: &[InputTensor<'_>],
        outputs: &mut [OutputTensor<'_>],
        targets: &mut [(usize, &mut [u8])],
        ranges: &BTreeMap<usize, Vec<(u64, u64)>>,
    ) -> Result<(), String> {
        let inputs = resident_inputs(inputs);
        let mut outputs = resident_outputs(outputs);
        self.execute_and_download(stage, &inputs, &mut outputs, targets, ranges)
    }

    fn invoke(
        &mut self,
        stage: usize,
        inputs: &[InputTensor<'_>],
        outputs: &mut [OutputTensor<'_>],
    ) -> Result<(), String> {
        let inputs = resident_inputs(inputs);
        let mut outputs = resident_outputs(outputs);
        self.execute(stage, &inputs, &mut outputs)
    }

    fn download_results(
        &mut self,
        stage: usize,
        outputs: &mut [OutputTensor<'_>],
        targets: &mut [(usize, &mut [u8])],
    ) -> Result<(), String> {
        let mut outputs = resident_outputs(outputs);
        self.download_results(stage, &mut outputs, targets)
    }

    fn download_result_spans(
        &mut self,
        stage: usize,
        outputs: &mut [OutputTensor<'_>],
        targets: &mut [(usize, &mut [u8])],
        ranges: &BTreeMap<usize, Vec<(u64, u64)>>,
    ) -> Result<(), String> {
        let mut outputs = resident_outputs(outputs);
        self.download_result_spans(stage, &mut outputs, targets, ranges)
    }

    fn download_output_range(
        &mut self,
        stage: usize,
        output: &mut OutputTensor<'_>,
        offset: u64,
        length: u64,
    ) -> Result<(), String> {
        use crate::runtime::resident::OutputPort;
        let mut output = OutputPort {
            ordinal: output.ordinal,
            identity: output.identity,
            bytes: &mut *output.bytes,
        };
        self.download_output_range(stage, &mut output, offset, length)
    }

    fn can_reuse_device_input(
        &self,
        stage: usize,
        port: usize,
        identity: u64,
        active_bytes: u64,
    ) -> bool {
        self.can_reuse_device_input(stage, port, identity, active_bytes)
    }

    fn mark_whole_output(&mut self, stage: usize, port: usize) {
        ResidentProgram::mark_whole_output(self, stage, port)
    }

    fn can_defer_output(&self, stage: usize, port: usize) -> bool {
        self.can_defer_output(stage, port)
    }

    fn downloads_cover(&self, stage: usize, port: usize, bytes: u64) -> bool {
        self.downloads_cover(stage, port, bytes)
    }

    fn can_reuse_mutable_input(
        &self,
        stage: usize,
        port: usize,
        identity: u64,
    ) -> bool {
        self.can_reuse_mutable_input(stage, port, identity)
    }

    fn relayout_mutable_input(
        &mut self,
        stage: usize,
        port: usize,
        identity: u64,
    ) -> Result<bool, String> {
        ResidentProgram::relayout_mutable_input(self, stage, port, identity)
    }

    fn invalidate(&mut self, identity: u64) {
        ResidentProgram::invalidate(self, identity)
    }

    fn retire(&mut self, identity: u64) {
        ResidentProgram::retire(self, identity)
    }

    fn input_layouts_agree(
        &self,
        stage: usize,
        port: usize,
        other_stage: usize,
        other_port: usize,
    ) -> bool {
        self.input_layouts_agree(stage, port, other_stage, other_port)
    }

    fn download_input_range(
        &mut self,
        stage: usize,
        port: usize,
        identity: u64,
        bytes: &mut [u8],
        offset: u64,
        length: u64,
    ) -> Result<(), String> {
        self.download_input_range(stage, port, identity, bytes, offset, length)
    }

    fn output_shares_input_block(&self, stage: usize, port: usize) -> bool {
        self.output_shares_input_block(stage, port)
    }

    fn holds_output(&self, stage: usize, port: usize, identity: u64) -> bool {
        self.holds_output(stage, port, identity)
    }

    fn input_current(
        &self,
        stage: usize,
        port: usize,
        identity: u64,
        bytes: u64,
    ) -> bool {
        self.input_current(stage, port, identity, bytes)
    }

    fn holds_input(&self, stage: usize, port: usize, identity: u64) -> bool {
        self.holds_input(stage, port, identity)
    }

    fn input_unchanged(&self, stage: usize, port: usize) -> bool {
        ResidentProgram::input_unchanged(self, stage, port)
    }

    fn download_pieces(&mut self, pieces: &[Piece]) -> Result<(), String> {
        use crate::runtime::resident::HeldPiece;
        let held = pieces
            .iter()
            .map(|piece| HeldPiece {
                stage: piece.stage,
                port: piece.port,
                identity: piece.identity,
                input: piece.input,
                bytes: piece.bytes,
                size: piece.size,
                offset: piece.offset,
                length: piece.length,
                marker: core::marker::PhantomData,
            })
            .collect::<Vec<_>>();
        ResidentProgram::download_pieces(self, &held)
    }

    fn release(&mut self, released: &dyn Fn(u64) -> bool) {
        ResidentProgram::release(self, released)
    }

    fn flush(&mut self) -> Result<(), String> {
        ResidentProgram::flush(self)
    }

    fn moved(&self) -> (u64, u64) {
        let moved = ResidentProgram::moved(self);
        (moved.read_only, moved.other)
    }
}

fn resident_inputs<'a>(
    inputs: &'a [InputTensor<'a>],
) -> Vec<crate::runtime::resident::InputPort<'a>> {
    use crate::runtime::resident::{InputPort, InputResidency as Residency};
    inputs
        .iter()
        .enumerate()
        .map(|(ordinal, input)| InputPort {
            ordinal,
            identity: input.identity,
            bytes: input.bytes,
            zero_padded_prefix: input.zero_padded_prefix,
            unwritten: input.unwritten,
            changed: input.changed,
            residency: match input.residency {
                InputResidency::HostUpdated => Residency::HostUpdated,
                InputResidency::ReadOnly => Residency::ReadOnly,
                InputResidency::Mutable => Residency::Mutable,
                InputResidency::DeviceResident => Residency::DeviceResident,
                InputResidency::DeviceResidentMutable => {
                    Residency::DeviceResidentMutable
                }
            },
        })
        .collect()
}

fn resident_outputs<'a>(
    outputs: &'a mut [OutputTensor<'_>],
) -> Vec<crate::runtime::resident::OutputPort<'a>> {
    use crate::runtime::resident::OutputPort;
    outputs
        .iter_mut()
        .map(|output| OutputPort {
            ordinal: output.ordinal,
            identity: output.identity,
            bytes: &mut *output.bytes,
        })
        .collect()
}

pub(crate) struct InputTensor<'a> {
    pub(crate) identity: u64,
    pub(crate) bytes: &'a [u8],
    pub(crate) residency: InputResidency,
    pub(crate) zero_padded_prefix: bool,
    /// No host write reached these read-only bytes since the identity's
    /// previous call: every page stayed sealed.
    pub(crate) unwritten: bool,
    /// Byte ranges the host wrote at most since the identity's previous
    /// call; every other byte stayed protected.
    pub(crate) changed: Option<&'a [(u64, u64)]>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum InputResidency {
    HostUpdated,
    ReadOnly,
    Mutable,
    DeviceResident,
    DeviceResidentMutable,
}

/// One device-held byte range of a tensor (`DirtyOutput`) to bring back.
#[derive(Copy, Clone)]
pub(crate) struct Piece {
    pub(crate) stage: usize,
    pub(crate) port: usize,
    pub(crate) identity: u64,
    pub(crate) input: bool,
    /// The tensor's host bytes.
    pub(crate) bytes: *mut u8,
    pub(crate) size: usize,
    pub(crate) offset: u64,
    pub(crate) length: u64,
}

pub(crate) struct OutputTensor<'a> {
    pub(crate) ordinal: usize,
    pub(crate) identity: u64,
    pub(crate) bytes: &'a mut [u8],
}

pub(crate) trait ResidentExecution: Send {
    /// The call about to run on `stage` names these input ports:
    /// `(identity, bytes, file-backed constant)`. An executor over several
    /// cards picks the card of the call here, before any other question
    /// about it.
    fn place(&mut self, _stage: usize, _ports: &[(u64, u64, bool)]) {}
    fn invoke_and_download(
        &mut self,
        stage: usize,
        inputs: &[InputTensor<'_>],
        outputs: &mut [OutputTensor<'_>],
        targets: &mut [(usize, &mut [u8])],
        ranges: &BTreeMap<usize, Vec<(u64, u64)>>,
    ) -> Result<(), String> {
        self.invoke(stage, inputs, outputs)?;
        self.download_result_spans(stage, outputs, targets, ranges)
    }
    fn invoke(
        &mut self,
        stage: usize,
        inputs: &[InputTensor<'_>],
        outputs: &mut [OutputTensor<'_>],
    ) -> Result<(), String>;
    fn download_results(
        &mut self,
        stage: usize,
        outputs: &mut [OutputTensor<'_>],
        targets: &mut [(usize, &mut [u8])],
    ) -> Result<(), String>;
    fn download_result_spans(
        &mut self,
        stage: usize,
        outputs: &mut [OutputTensor<'_>],
        targets: &mut [(usize, &mut [u8])],
        _ranges: &BTreeMap<usize, Vec<(u64, u64)>>,
    ) -> Result<(), String> {
        self.download_results(stage, outputs, targets)
    }
    fn download_output_range(
        &mut self,
        stage: usize,
        output: &mut OutputTensor<'_>,
        offset: u64,
        length: u64,
    ) -> Result<(), String>;
    fn can_reuse_device_input(
        &self,
        _stage: usize,
        _port: usize,
        _identity: u64,
        _active_bytes: u64,
    ) -> bool {
        false
    }
    /// Stage `stage` writes every byte of output port `port`.
    fn mark_whole_output(&mut self, _stage: usize, _port: usize) {}
    fn can_defer_output(&self, _stage: usize, _port: usize) -> bool {
        false
    }
    /// The downloads of output `port` of `stage` write every byte of its
    /// first `bytes` host bytes.
    fn downloads_cover(
        &self,
        _stage: usize,
        _port: usize,
        _bytes: u64,
    ) -> bool {
        false
    }
    fn can_reuse_mutable_input(
        &self,
        _stage: usize,
        _port: usize,
        _identity: u64,
    ) -> bool {
        false
    }
    /// Move a mutable input's latest device rows into this stage's layout on
    /// the device; answers whether that layout holds them now.
    fn relayout_mutable_input(
        &mut self,
        _stage: usize,
        _port: usize,
        _identity: u64,
    ) -> Result<bool, String> {
        Ok(false)
    }
    /// The device copy of `identity` stops matching the guest bytes.
    fn invalidate(&mut self, _identity: u64) {}
    /// The guest returns `identity`'s bytes: its device buffers join the
    /// spare ones.
    fn retire(&mut self, identity: u64) {
        self.invalidate(identity)
    }
    fn input_layouts_agree(
        &self,
        _stage: usize,
        _port: usize,
        _other_stage: usize,
        _other_port: usize,
    ) -> bool {
        false
    }
    fn download_input_range(
        &mut self,
        _stage: usize,
        _port: usize,
        _identity: u64,
        _bytes: &mut [u8],
        _offset: u64,
        _length: u64,
    ) -> Result<(), String> {
        Err("resident executor holds no mutable input rows".into())
    }
    fn output_shares_input_block(&self, _stage: usize, _port: usize) -> bool {
        true
    }
    fn holds_output(
        &self,
        _stage: usize,
        _port: usize,
        _identity: u64,
    ) -> bool {
        false
    }
    /// Whether a host-updated input's device copy holds the identity's
    /// latest generation, so an unchanged call uploads nothing.
    fn input_current(
        &self,
        _stage: usize,
        _port: usize,
        _identity: u64,
        _bytes: u64,
    ) -> bool {
        false
    }
    /// Whether an initialized device tensor of the port's layout holds the
    /// identity: a read-only input whose host bytes stay unwritten reads it
    /// in place.
    fn holds_input(&self, _stage: usize, _port: usize, _identity: u64) -> bool {
        false
    }
    /// Whether the last call of `stage` met the port's host bytes equal to
    /// the call before's.
    fn input_unchanged(&self, _stage: usize, _port: usize) -> bool {
        false
    }
    /// Complete every device call the executor queued.
    fn flush(&mut self) -> Result<(), String> {
        Ok(())
    }
    /// Bring several device-held pieces back, in one submission where the
    /// executor batches them.
    fn download_pieces(&mut self, pieces: &[Piece]) -> Result<(), String> {
        for piece in pieces {
            let host = unsafe {
                std::slice::from_raw_parts_mut(piece.bytes, piece.size)
            };
            if piece.input {
                self.download_input_range(
                    piece.stage,
                    piece.port,
                    piece.identity,
                    host,
                    piece.offset,
                    piece.length,
                )?;
            } else {
                let mut span = OutputTensor {
                    ordinal: piece.port,
                    identity: piece.identity,
                    bytes: host,
                };
                self.download_output_range(
                    piece.stage,
                    &mut span,
                    piece.offset,
                    piece.length,
                )?;
            }
        }
        Ok(())
    }
    /// Drop the host records of the tensor identities `released` selects.
    fn release(&mut self, _released: &dyn Fn(u64) -> bool) {}
    /// Host-to-device bytes moved so far: read-only inputs (constants),
    /// then every other input.
    fn moved(&self) -> (u64, u64) {
        (0, 0)
    }
}

/// The executor of a deployment that left: every device question answers
/// that nothing is held.
struct Withdrawn;

impl ResidentExecution for Withdrawn {
    fn invoke(
        &mut self,
        _stage: usize,
        _inputs: &[InputTensor<'_>],
        _outputs: &mut [OutputTensor<'_>],
    ) -> Result<(), String> {
        Err("the deployment left its devices".into())
    }

    fn download_results(
        &mut self,
        _stage: usize,
        _outputs: &mut [OutputTensor<'_>],
        _targets: &mut [(usize, &mut [u8])],
    ) -> Result<(), String> {
        Err("the deployment left its devices".into())
    }

    fn download_output_range(
        &mut self,
        _stage: usize,
        _output: &mut OutputTensor<'_>,
        _offset: u64,
        _length: u64,
    ) -> Result<(), String> {
        Err("the deployment left its devices".into())
    }
}

/// Captured input bytes by host range, from [`SHARED_CAPTURE`] bytes on:
/// the buckets that read one unchanged range (the weights a prefill and a
/// decode stage both read) hold one copy.
static CAPTURES: Mutex<Captures> = Mutex::new(BTreeMap::new());

/// Captured input bytes by host range and length.
type Captures = BTreeMap<(u64, usize), std::sync::Weak<Vec<u8>>>;

/// The captured bytes of the input `bytes` at host address `host`: a copy
/// an earlier capture holds when its bytes equal these, else a new copy.
fn captured(host: u64, bytes: &[u8]) -> Arc<Vec<u8>> {
    if bytes.len() < SHARED_CAPTURE {
        return Arc::new(bytes.to_vec());
    }
    let Ok(mut held) = CAPTURES.lock() else {
        return Arc::new(bytes.to_vec());
    };
    held.retain(|_, copy| copy.strong_count() > 0);
    if let Some(copy) = held
        .get(&(host, bytes.len()))
        .and_then(std::sync::Weak::upgrade)
        && copy.as_slice() == bytes
    {
        return copy;
    }
    let copy = Arc::new(bytes.to_vec());
    held.insert((host, bytes.len()), Arc::downgrade(&copy));
    copy
}

/// Guest bytes one traced call reads from the host, and the bytes its CPU
/// body left, port by port of its stage plan.
#[derive(Clone, Default)]
struct Capture {
    /// Input ports: host bytes before the call; `None` for file-backed ports.
    before: Vec<Option<Arc<Vec<u8>>>>,
    /// Observable ports after the call: (output side, port, bytes).
    after: Vec<(bool, usize, Vec<u8>)>,
    complete: bool,
}

struct BucketObserved {
    bucket: ObservedBucket,
    plan: StagePlan,
    capture: Capture,
    /// Host address of the guest memory the call ran in.
    guest: usize,
    /// Candidate calls observed before this bucket's first call.
    sequence: u64,
    /// The callees of the candidate calls open around this bucket's first
    /// call.
    within: BTreeSet<u32>,
}

/// The argument words one set of a callee's calls names and how the calls
/// use them: a callee whose control flow follows its values reads and
/// dereferences another set on each path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Variant {
    pub(crate) protocol: Protocol,
    /// Where each word lives: argument registers or array words, then
    /// structure fields.
    pub(crate) paths: Vec<WordPath>,
    pub(crate) values: Mask,
    pub(crate) geometry: Mask,
    pub(crate) address_values: Mask,
    pub(crate) addresses: Mask,
    /// The indices of the value words, in word order.
    pub(crate) indices: Vec<u32>,
}

impl Variant {
    fn of(trace: &crate::compiler::trace::CallTrace) -> Self {
        let values = trace.values();
        Self {
            protocol: trace.protocol,
            paths: trace.paths.clone(),
            indices: values.iter().collect(),
            values,
            geometry: trace.geometry.clone(),
            address_values: trace.address_values.clone(),
            addresses: trace.addresses(),
        }
    }

    /// The bucket key of `words` under variant ordinal `variant`, as
    /// [`variant_key`] answers it for the variant's value words.
    pub(super) fn key(&self, variant: usize, words: &[u64]) -> Vec<u64> {
        let mut key = Vec::with_capacity(self.indices.len() + 1);
        key.push(variant.to_u64());
        key.extend(
            self.indices
                .iter()
                .filter_map(|&index| words.get(index as usize).copied()),
        );
        key
    }
}

#[derive(Default)]
struct CalleeObserved {
    /// A trace of this callee failed before any bucket was known.
    failure: Option<String>,
    /// The variants of the callee's traced calls, in trace order.
    variants: Vec<Variant>,
    /// Buckets by [`variant_key`].
    buckets: BTreeMap<Vec<u64>, BucketObserved>,
    retained: BTreeMap<Vec<u64>, String>,
    /// Observed calls of the callee that named file-backed constants, by
    /// sequence.
    noted: BTreeSet<u64>,
}

/// Key of one bucket among a callee's variants: the variant's ordinal, then
/// the values of its value words.
pub(super) fn variant_key(
    variant: usize,
    words: &[u64],
    values: &Mask,
) -> Vec<u64> {
    let mut key = vec![variant.to_u64()];
    key.extend(bucket_key(words, values));
    key
}

/// What one bound call enters with: the host file its call site filled and
/// the guest stack pointer of the call.
#[derive(Copy, Clone)]
pub(super) struct Arrival {
    pub(crate) file: *mut u64,
    pub(crate) stack: u64,
}

impl Arrival {
    /// The argument registers, or the array address of a words-protocol call
    /// in the first.
    fn registers(&self) -> &[u64] {
        unsafe { core::slice::from_raw_parts(self.file, FILE_WORDS) }
    }

    /// The words of this call along `paths`; `None` where a field lies
    /// outside guest memory.
    fn words(
        &self,
        protocol: Protocol,
        paths: &[WordPath],
        memory: *const u8,
        capacity: usize,
    ) -> Option<Vec<u64>> {
        unsafe {
            crate::compiler::trace::resolve(
                paths,
                protocol,
                self.registers(),
                memory,
                capacity.to_u64(),
            )
        }
    }
}

/// Guest ranges whose bytes complete the capture of the last traced call
/// once it returns.
/// Where a fresh port's address lies as the call returns: at a guest
/// offset, or at an offset inside another fresh port's buffer (its ordinal
/// among the fresh ports).
#[derive(Copy, Clone, Debug)]
enum FreshAt {
    Guest(u64),
    Inside(usize, u64),
}

struct Pending {
    callee: u32,
    key: Vec<u64>,
    ranges: Vec<(bool, usize, u64, u64)>,
    /// Fresh ports: (output ordinal, where the buffer's address lies as the
    /// call returns, bytes, pointer bytes).
    fresh: Vec<(usize, FreshAt, u64, usize)>,
    /// Candidate ordinal and guest stack pointer of the call.
    ordinal: usize,
    stack: u64,
    memory: usize,
    capacity: usize,
}

#[derive(Default)]
struct Observed {
    callees: BTreeMap<u32, CalleeObserved>,
    pending: Option<Pending>,
    /// File-backed constants of the warm-up's candidate calls, in the order
    /// the calls first name them: (host address, bytes, call).
    constants: Vec<(u64, u64, u64)>,
    /// The host ranges the constants cover: start to end, disjoint.
    named: BTreeMap<u64, u64>,
    /// Candidate calls observed so far.
    calls: u64,
    /// Candidate calls ran since the guest last answered a work.
    active: bool,
    /// Buckets traced since the guest last answered a work whose callee's
    /// closure carries an operator row.
    row_traces: usize,
    /// Answered works that traced or met a bucket.
    works: usize,
    /// Candidates whose observed calls arrived inside a covering call.
    covered: BTreeSet<usize>,
    /// Selected candidates computing operator rows that arrived inside the
    /// calls of each candidate, by the enclosing candidate's ordinal.
    inside: BTreeMap<usize, BTreeSet<usize>>,
    /// The host ranges of the file-backed constants the observed calls
    /// inside the calls of each candidate named (start to end, disjoint),
    /// with their bytes, by the enclosing candidate's ordinal.
    enclosed: BTreeMap<usize, (BTreeMap<u64, u64>, u64)>,
    /// Candidates whose first observed call left the calls inside it to
    /// their own observation.
    deferred: BTreeSet<usize>,
}

/// Each served plan by (callee, [`classes::entry_key`]): its stage ordinal
/// and the plan.
type PlanTable = BTreeMap<(u32, Vec<u64>), (usize, Arc<StagePlan>)>;

/// Host copies of one stage's mutable inputs and output bytes, by stage.
type Scratch = BTreeMap<usize, (Vec<Vec<u8>>, Vec<Vec<u8>>)>;

/// Per stage: the port spans (address, bytes) of its last call that took
/// bytes in place, and the ports among them that met another.
type Meets = BTreeMap<usize, (Vec<(u64, u64)>, Vec<usize>)>;

/// Traced ride-alongs by (page, stage, port, input): pieces and bytes.
type Rides = BTreeMap<(usize, usize, usize, bool), (u64, u64)>;

/// The served deployment: compiled stages, their plans and the device.
struct Deployed {
    prepared: PreparedOffloads,
    /// (callee, [`classes::entry_key`]) → (stage ordinal, plan).
    plans: RwLock<PlanTable>,
    /// The served variants of each callee by variant ordinal, in trace
    /// order.
    shapes: BTreeMap<u32, Vec<(usize, Variant)>>,
    /// Runtime word of each (callee, variant ordinal) whose stages serve
    /// capacity classes.
    runtime: BTreeMap<(u32, usize), u32>,
    resident: Mutex<Box<dyn ResidentExecution>>,
    /// Callees with a served stage: every other bound call runs its CPU
    /// body at once.
    served: RwLock<BTreeSet<u32>>,
    /// By covering callee: the callees whose captures ran inside its calls
    /// while its own captures all ran on the device. Their plans stay out
    /// of `served` until the covering callee runs its CPU body for good.
    standby: RwLock<BTreeMap<u32, BTreeSet<u32>>>,
    /// Stage ordinals whose replay guards a row-written integer: their
    /// calls complete before the guest reads on, so a guard outside its
    /// range hands the call to its CPU body.
    guarded: BTreeSet<usize>,
}

struct Execution {
    bytes: Vec<u8>,
    /// The guest bytes a work of the image addresses: its linear memory up
    /// to the private stack window.
    capacity: usize,
    image: Arc<polytime_core::ir::Image>,
    tracer: OnceLock<Result<Tracer, String>>,
    phase: AtomicU8,
    observed: Mutex<Observed>,
    deployed: OnceLock<Deployed>,
    dirty: Mutex<Vec<DirtyOutput>>,
    /// Per stage: host copies of mutable inputs and output bytes.
    scratch: Mutex<Scratch>,
    meets: Mutex<Meets>,
    guest_base: AtomicU64,
    guest_bytes: AtomicUsize,
    page_tables: Mutex<PageTables>,
    /// Tensor-start counters of the active page table: the emitted release
    /// gate reads them.
    page_pointer: AtomicPtr<AtomicU32>,
    page_count: AtomicUsize,
    /// The active page table.
    table: AtomicPtr<PageTable>,
    /// Page ranges whose records or protection changed since the last
    /// settle.
    touched: Mutex<Vec<(usize, usize)>>,
    /// Pages the fault handler opened inside a runtime operation.
    opened: [AtomicUsize; OPENED_SLOTS],
    opened_count: AtomicUsize,
    /// Sorted page-aligned guest ranges a host operation of the current
    /// work reads or writes in place: they hold no device record.
    host_ranges: Mutex<Vec<(u64, u64)>>,
    /// Host-held inputs whose pages stayed protected after their latest
    /// call: start → what that call saw.
    watched: Mutex<BTreeMap<u64, Watched>>,
    /// Sorted pages a guest access of the current work touched beside device
    /// bytes.
    hot: Mutex<Vec<usize>>,
    /// Traced ride-alongs of the current work: (page, stage, port, input) →
    /// (pieces, bytes).
    rides: Mutex<Rides>,
    /// Advances whenever a sealed page opens.
    seal_epoch: AtomicU64,
    /// Output ports `(stage, port)` the guest read on the device's side:
    /// their calls download them with the call in place of deferring them.
    read_outputs: Mutex<BTreeSet<(usize, usize)>>,
    /// The pages of the latest seal losses ([`SealLog`]).
    seal_log: SealLog,
    /// Device calls served: one single-step budget per page between two.
    calls: AtomicU64,
    answers: AtomicU64,
    reported: Mutex<[u64; 7]>,
    /// Guest offset where the heap ends and the stack window begins: device
    /// bytes below it reach the guest through closed pages only.
    heap_end: u64,
    lazy: bool,
    /// The host holds each work boundary until the deployment serves.
    wait: bool,
    /// Port callees observe warm-up: guest file reads are recorded.
    observing: AtomicBool,
    /// Calls and inclusive time per candidate ordinal, and the selection.
    profile: profile::Profile,
    /// The records each candidate's closure reaches, sorted: a call whose
    /// site lies outside an open call's closure follows that call's return.
    closures: Vec<Vec<u32>>,
    /// Whether each candidate's closure carries an operator row: an
    /// operator row follows the return of every open call whose closure
    /// carries none.
    rows: Vec<bool>,
    /// Candidates of the linear class bound for the warm-up profile alone:
    /// their calls keep their CPU bodies untraced, and the stored profile
    /// binds the ranked ones to the linear deployment of the next process.
    profiled: Vec<bool>,
    /// This execution counts among [`DEVICES`].
    devices: AtomicBool,
    /// When the image bound its candidates: phase records count from here.
    bound_at: std::time::Instant,
    /// Every phase this execution entered, with its seconds from `opened`.
    phases: Mutex<Vec<(u8, f64)>>,
    /// Bound calls of the serving phase that ran on the device and that
    /// ran their CPU bodies.
    served: AtomicU64,
    declined: AtomicU64,
    /// Per candidate ordinal: a served stage holds the callee. A bound call
    /// of every other candidate runs its CPU body at once.
    held: Box<[AtomicBool]>,
    /// What the last served-work report held: answers, device calls, CPU
    /// calls, read-only and other host-to-device bytes.
    served_report: Mutex<[u64; 5]>,
    /// Candidate ordinals whose covered arrival the log names.
    covered_named: Mutex<BTreeSet<usize>>,
    /// Calls in a row whose stage answered with the CPU body, by callee.
    answered: Mutex<BTreeMap<u32, usize>>,
    /// The deployment thread, while it reads the observed guest memory.
    deploying: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// The guest memory the warm-up observed leaves: the deployment stops at
    /// its next phase.
    leaving: AtomicBool,
}

impl Execution {
    /// Enter `phase`: the phase record of the image lands in the fs root
    /// beside its plans, where a measurement reads the lifecycle.
    fn enter(&self, phase: u8) {
        self.phase.store(phase, Ordering::Release);
        self.record_phase();
    }

    /// Publish the callees `served` holds to the bound calls: a candidate a
    /// served stage holds enters the device path, every other one its CPU
    /// body at once.
    fn hold(&self, served: &BTreeSet<u32>) {
        for (held, record) in self.held.iter().zip(&self.profile.records) {
            held.store(served.contains(record), Ordering::Release);
        }
    }

    /// Store the phase record: every phase entered so far and, while
    /// serving, the served-work counters.
    fn record_phase(&self) {
        let phase = self.phase.load(Ordering::Acquire);
        let seconds = self.bound_at.elapsed().as_secs_f64();
        let phases = match self.phases.lock() {
            Ok(mut phases) => {
                if phases.last().is_none_or(|&(last, _)| last != phase) {
                    phases.push((phase, seconds));
                }
                phases
                    .iter()
                    .map(|&(phase, at)| {
                        polytime_core::json::json!({
                            "phase": phase_name(phase),
                            "seconds": at,
                        })
                    })
                    .collect::<Vec<_>>()
            }
            Err(_) => Vec::new(),
        };
        let report = self
            .served_report
            .lock()
            .map(|report| *report)
            .unwrap_or_default();
        ::wasm_direct_core::tracing::info!(
            "Polytime phase {} after {seconds:.1} s",
            phase_name(phase)
        );
        cache::store_phase(
            &self.bytes,
            &polytime_core::json::json!({
                "executable": cache::executable(),
                "phase": phase_name(phase),
                "phases": phases,
                "served": {
                    "answers": report[0],
                    "device_calls": report[1],
                    "cpu_calls": report[2],
                    "read_only_h2d_bytes": report[3],
                    "other_h2d_bytes": report[4],
                },
            }),
        );
    }

    /// One answered work of the serving phase: its device calls, the bound
    /// calls that ran their CPU bodies, and the host-to-device bytes of
    /// read-only (constant) and other inputs. The record follows at every
    /// power-of-two answer from [`SERVED_RECORD_ANSWERS`] on.
    fn report_served(&self, deployed: &Deployed) {
        let moved = deployed
            .resident
            .lock()
            .map(|resident| resident.moved())
            .unwrap_or_default();
        let now = [
            0,
            self.served.load(Ordering::Acquire),
            self.declined.load(Ordering::Acquire),
            moved.0,
            moved.1,
        ];
        let Ok(mut last) = self.served_report.lock() else {
            return;
        };
        let answers = last[0] + 1;
        ::wasm_direct_core::tracing::info!(
            "Polytime served work {answers}: {} device calls, {} bound calls \
             on their CPU bodies, {} B read-only and {} B other \
             host-to-device",
            now[1] - last[1],
            now[2] - last[2],
            now[3] - last[3],
            now[4] - last[4]
        );
        *last = [answers, now[1], now[2], now[3], now[4]];
        drop(last);
        if answers.is_power_of_two() && answers >= SERVED_RECORD_ANSWERS {
            self.record_phase();
        }
    }

    /// Warm-up ends: guest file reads leave this execution's concern.
    fn stop_observing(&self) {
        if self.observing.swap(false, Ordering::AcqRel) {
            OBSERVERS.fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// From here on this execution holds device bytes at times.
    fn hold_devices(&self) {
        if !self.devices.swap(true, Ordering::AcqRel) {
            DEVICES.fetch_add(1, Ordering::AcqRel);
        }
    }
}

impl Drop for Execution {
    fn drop(&mut self) {
        self.stop_observing();
        if self.devices.load(Ordering::Acquire) {
            DEVICES.fetch_sub(1, Ordering::AcqRel);
        }
        protect::unregister(self);
    }
}

/// Guest bytes a device call wrote and the guest has yet to read back: an
/// output port, or rows of a mutable input the call wrote in place.
#[derive(Copy, Clone)]
struct DirtyOutput {
    stage: usize,
    port: usize,
    port_base: u64,
    port_bytes: usize,
    row_bytes: usize,
    address: u64,
    bytes: usize,
    /// Rows of mutable input `port`, held in the device allocation of the
    /// tensor at `port_base` that `stage`'s layout names.
    input: bool,
}

/// One host-held input at the end of its latest call. A guest or kernel
/// write to a closed or sealed page of it opens the page first, and every
/// opening stamps the page.
#[derive(Clone)]
struct Watched {
    bytes: u64,
    /// The page table's open sequence then.
    seq: u64,
    /// The seal epoch then when every page was sealed, else `u64::MAX`.
    epoch: u64,
    /// Page ranges open then: the guest writes them unstamped, so the
    /// input reads as written there.
    open: Vec<(usize, usize)>,
}

/// The active page table and the tables emitted code still reads.
#[derive(Default)]
struct PageTables {
    active: Option<Box<PageTable>>,
    #[expect(
        clippy::vec_box,
        reason = "a retired table's address stays published to the emitted \
                  image, so it stays where it is allocated"
    )]
    retired: Vec<Box<PageTable>>,
}

struct CallContext {
    execution: Arc<Execution>,
    callee: u32,
    /// The candidate's ordinal in the execution's profile.
    ordinal: usize,
    protocol: Protocol,
    /// The record of the call site.
    caller: u32,
}

pub(crate) struct OffloadModule {
    #[expect(
        clippy::vec_box,
        reason = "each context's address reaches the emitted image, so it \
                  stays where it is allocated"
    )]
    _contexts: Vec<Box<CallContext>>,
    bindings: Vec<OffloadBinding>,
    execution: Option<Arc<Execution>>,
    linear: Option<linear::LinearModule>,
}

impl OffloadModule {
    pub(crate) fn bindings(&self) -> &[OffloadBinding] {
        &self.bindings
    }

    /// The guest memory the port-class execution serves: its base address
    /// and bytes.
    pub(crate) fn guest(&self) -> Option<(u64, u64)> {
        let execution = self.execution.as_ref()?;
        let base = execution.guest_base.load(Ordering::Acquire);
        (base != 0).then(|| {
            (base, execution.guest_bytes.load(Ordering::Acquire).to_u64())
        })
    }

    /// The guest answered one work: the first answer after candidate calls
    /// ranks the candidates, and the first answer after traced buckets ends
    /// the warm-up and starts the deployment.
    pub(crate) fn answered(&self) {
        if let Some(linear) = &self.linear {
            linear.answered();
        }
        self.answered_device();
    }

    /// The device half of [`Self::answered`]: the port-class execution.
    fn answered_device(&self) {
        let Some(execution) = &self.execution else {
            return;
        };
        if profile::holds_open() {
            profile::leave_all();
        }
        // Host operations of the answered work have finished with its memory.
        if let Ok(mut shared) = execution.host_ranges.lock() {
            shared.clear();
        }
        // Device calls the answered work queued finish before the next work.
        if let Some(deployed) = execution.deployed.get()
            && let Ok(mut resident) = deployed.resident.lock()
            && let Err(error) = resident.flush()
        {
            ::wasm_direct_core::tracing::warn!(
                "Polytime queued device calls: {error}"
            );
        }
        let answers = execution.answers.fetch_add(1, Ordering::Relaxed) + 1;
        if protect::tracing() && execution.deployed.get().is_some() {
            // Per answered work: device calls and their time, guest faults
            // and their time, single steps, protection changes.
            let now = [
                execution.calls.load(Ordering::Relaxed),
                protect::CALL_NANOS.load(Ordering::Relaxed),
                protect::FAULTS.load(Ordering::Relaxed),
                protect::FAULT_NANOS.load(Ordering::Relaxed),
                protect::STEPS.load(Ordering::Relaxed),
                protect::PROTECTS.load(Ordering::Relaxed),
                protect::INVOKE_NANOS.load(Ordering::Relaxed),
            ];
            if let Ok(mut last) = execution.reported.lock() {
                let delta = core::array::from_fn::<u64, 7, _>(|index| {
                    now[index] - last[index]
                });
                *last = now;
                ::wasm_direct_core::tracing::info!(
                    "Polytime answer {answers}: {} device calls in {:.3} ms \
                     ({:.3} ms in the resident invocation), {} guest faults \
                     in {:.3} ms, {} single steps, {} protection changes, by \
                     site {:?}, faults by path {:?}",
                    delta[0],
                    to_f64(delta[1]) / 1e6,
                    to_f64(delta[6]) / 1e6,
                    delta[2],
                    to_f64(delta[3]) / 1e6,
                    delta[4],
                    delta[5],
                    protect::SITES
                        .iter()
                        .map(|site| site.swap(0, Ordering::Relaxed))
                        .collect::<Vec<_>>(),
                    protect::REASONS
                        .iter()
                        .map(|reason| reason.swap(0, Ordering::Relaxed))
                        .collect::<Vec<_>>()
                );
            }
        }
        if protect::tracing() && execution.deployed.get().is_some() {
            execution.trace_hot(answers);
        }
        // Hot pages belong to the answered work: the next work heats the
        // pages its own accesses touch beside device bytes.
        if let Ok(mut hot) = execution.hot.lock() {
            hot.clear();
        }
        if execution.lazy
            && execution.deployed.get().is_some()
            && answers.is_power_of_two()
        {
            ::wasm_direct_core::tracing::info!(
                "Polytime host visibility after {answers} answers: {} page \
                 faults ({} outside records, {} single steps), {} runtime \
                 page opens, {} protection changes",
                protect::FAULTS.load(Ordering::Relaxed),
                protect::SHARED.load(Ordering::Relaxed),
                protect::STEPS.load(Ordering::Relaxed),
                protect::OPENS.load(Ordering::Relaxed),
                protect::PROTECTS.load(Ordering::Relaxed)
            );
        }
        match execution.phase.load(Ordering::Acquire) {
            PROFILING => {
                execution.rank();
                return;
            }
            SERVING => {
                if let Some(deployed) = execution.deployed.get() {
                    execution.report_served(deployed);
                }
            }
            _ => {}
        }
        let Ok(mut observed) = execution.observed.lock() else {
            return;
        };
        // Observation ends with a work that traced no new bucket of a callee
        // computing operator rows, once any bucket exists, or after
        // OBSERVE_WORKS observed works: a later work enters at times a step
        // the first one left out (a prompt the guest prefills), and a guest
        // whose works trace zero buckets leaves the observation with its CPU
        // bodies.
        let active = core::mem::take(&mut observed.active);
        let traced = core::mem::take(&mut observed.row_traces);
        let any = observed
            .callees
            .values()
            .any(|callee| !callee.buckets.is_empty());
        if active {
            observed.works += 1;
        }
        // A selected candidate computing operator rows that the profiled
        // work entered, untraced and unmet inside every covering call, keeps
        // the observation open: a later work enters it at times.
        let pending = (0..execution.profile.records.len())
            .filter(|&ordinal| {
                execution.profile.selected(ordinal)
                    && execution.profile.calls[ordinal].load(Ordering::Acquire)
                        > 0
                    && !observed.covered.contains(&ordinal)
                    && execution.closures.get(ordinal).is_some_and(|closure| {
                        crate::compiler::source::computes_rows(
                            &execution.image,
                            closure,
                        )
                    })
                    && observed
                        .callees
                        .get(&execution.profile.records[ordinal])
                        .is_none_or(|callee| {
                            callee.buckets.is_empty()
                                && callee.failure.is_none()
                                && callee.retained.is_empty()
                        })
            })
            .count();
        let ended = active
            && ((any && traced == 0 && pending == 0)
                || observed.works >= OBSERVE_WORKS);
        let observed_works = observed.works;
        // The guest reuses the bytes of the last traced call after it
        // answered; a capture still pending stays incomplete.
        observed.pending = None;
        drop(observed);
        if ended
            && execution
                .phase
                .compare_exchange(
                    OBSERVING,
                    PLANNING,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
        {
            execution.record_phase();
            execution.stop_observing();
            execution.store_warm_up();
            ::wasm_direct_core::tracing::info!(
                "Polytime warm-up ends after {} observed works, the last \
                 tracing no new stage that computes operator rows; the \
                 deployment starts",
                observed_works
            );
            let deploying = execution.clone();
            match std::thread::Builder::new()
                .name("polytime-npu-deploy".into())
                .spawn(move || deploy(&deploying))
            {
                Ok(handle) => {
                    if let Ok(mut held) = execution.deploying.lock() {
                        *held = Some(handle);
                    }
                }
                Err(error) => {
                    ::wasm_direct_core::tracing::warn!(
                        "Polytime deployment thread: {error}"
                    );
                }
            }
            // A host that requests resident placement waits at the work
            // boundary, while the captured guest memory stays available.
            if execution.wait {
                let handle = execution
                    .deploying
                    .lock()
                    .ok()
                    .and_then(|mut held| held.take());
                if let Some(handle) = handle
                    && handle.join().is_err()
                {
                    ::wasm_direct_core::tracing::warn!(
                        "Polytime deployment worker panicked"
                    );
                }
            }
        }
    }

    /// A guest work leaves its memory: device bytes it left come back, and a
    /// deployment that reads the bytes the warm-up observed there finishes
    /// first.
    pub(crate) fn leave(&self) -> Result<(), String> {
        if let Some(linear) = &self.linear {
            linear.release_guest_memory();
        }
        let Some(execution) = &self.execution else {
            return Ok(());
        };
        let memory = execution
            .guest_base
            .load(Ordering::Acquire)
            .to_usize_or_max();
        let observed = || {
            execution.observed.lock().is_ok_and(|observed| {
                observed
                    .callees
                    .values()
                    .flat_map(|callee| callee.buckets.values())
                    .any(|bucket| bucket.guest == memory)
            })
        };
        if memory != 0 && observed() {
            execution.leaving.store(true, Ordering::Release);
            let handle = execution
                .deploying
                .lock()
                .ok()
                .and_then(|mut held| held.take());
            if let Some(handle) = handle {
                ::wasm_direct_core::tracing::info!(
                    "Polytime deployment waits: the guest memory the warm-up \
                     observed leaves"
                );
                let _ = handle.join();
            }
        }
        if let Ok(mut observed) = execution.observed.lock() {
            observed.pending = None;
        }
        if !execution.lazy {
            return Ok(());
        }
        if let Ok(mut shared) = execution.host_ranges.lock() {
            shared.clear();
        }
        let Some(deployed) = execution.deployed.get() else {
            return Ok(());
        };
        let _busy = Busy::enter();
        let mut dirty = execution
            .dirty
            .lock()
            .map_err(|_| "resident output state requires an available lock")?;
        if dirty.is_empty() {
            return Ok(());
        }
        let mut resident = deployed
            .resident
            .lock()
            .map_err(|_| "resident executor requires an available lock")?;
        execution.materialize(
            &mut dirty,
            &mut **resident,
            memory.to_u64(),
            execution.guest_bytes.load(Ordering::Acquire),
        )?;
        execution.settle(&mut dirty, &mut **resident)
    }
}

impl Execution {
    /// Whether observation traces the buckets of candidate `ordinal`: a
    /// port-class candidate whose closure carries an operator row, since a
    /// command schedule holds rows.
    fn traces(&self, ordinal: usize) -> bool {
        self.rows.get(ordinal) == Some(&true)
            && self.profiled.get(ordinal) == Some(&false)
    }

    /// Whether the log names candidate `ordinal`'s covered arrival now: once
    /// per candidate.
    fn covered_once(&self, ordinal: usize) -> bool {
        self.covered_named
            .lock()
            .is_ok_and(|mut named| named.insert(ordinal))
    }

    fn tracer(&self) -> Result<&Tracer, String> {
        self.tracer
            .get_or_init(|| Tracer::new(&self.image))
            .as_ref()
            .map_err(Clone::clone)
    }

    fn name(&self, record: u32) -> String {
        polyasm_format::ir::Program::record_name(&*self.image, record).into()
    }

    /// The profile as stored: this process's rows beside the rows the stored
    /// profile holds for records this profile binds elsewhere (the linear
    /// candidates it selected), so a later process binds them again.
    fn profile_json(&self) -> polytime_core::json::Value {
        let mut value = self.profile.json(&|record| self.name(record));
        let Some(stored) = cache::read_profile(&self.bytes) else {
            return value;
        };
        let kept = stored
            .get("records")
            .and_then(polytime_core::json::Value::as_array)
            .into_iter()
            .flatten()
            .filter(|row| {
                row.get("record")
                    .and_then(polytime_core::json::Value::as_u64)
                    .and_then(|record| u32::try_from(record).ok())
                    .is_some_and(|record| {
                        !self.profile.records.contains(&record)
                    })
            })
            .cloned()
            .collect::<Vec<_>>();
        if value.get("outer_ns").and_then(polytime_core::json::Value::as_u64) == Some(0)
        {
            value["outer_ns"] = stored["outer_ns"].clone();
        }
        if let Some(rows) = value
            .get_mut("records")
            .and_then(polytime_core::json::Value::as_array_mut)
        {
            rows.extend(kept);
        }
        value
    }

    /// The profiled work answered: the candidates whose inclusive time
    /// reaches [`profile::share`] of the outermost candidate time are
    /// selected, the profile lands in the fs root, and the next work traces.
    fn rank(&self) {
        let outer = self.profile.outer.load(Ordering::Acquire);
        if outer == 0 {
            return;
        }
        let ranked = self.profile.ranking();
        for &ordinal in &ranked {
            self.profile.selected[ordinal].store(true, Ordering::Release);
        }
        cache::store_profile(&self.bytes, &self.profile_json());
        if ranked.is_empty() {
            self.enter(CPU_ONLY);
            self.stop_observing();
            ::wasm_direct_core::tracing::info!(
                "Polytime warm-up profile: zero candidates reach 1/{} of {:.3} \
                 s of candidate time; candidate calls keep their CPU bodies",
                profile::share(),
                to_f64(outer) / 1e9
            );
            return;
        }
        ::wasm_direct_core::tracing::info!(
            "Polytime warm-up profile: {} candidates reach 1/{} of {:.3} s of \
             candidate time and trace from the next work: {}",
            ranked.len(),
            profile::share(),
            to_f64(outer) / 1e9,
            ranked
                .iter()
                .map(|&ordinal| {
                    format!(
                        "{} ({}, {} calls, {:.3} s)",
                        self.profile.records[ordinal],
                        self.name(self.profile.records[ordinal]),
                        self.profile.calls[ordinal].load(Ordering::Acquire),
                        to_f64(
                            self.profile.nanos[ordinal].load(Ordering::Acquire)
                        ) / 1e9
                    )
                })
                .collect::<Vec<_>>()
                .join(", ")
        );
        self.enter(OBSERVING);
    }

    /// The warm-up's bucket plans and its profile land in the fs root.
    fn store_warm_up(&self) {
        let rows = match self.observed.lock() {
            Ok(observed) => observed
                .callees
                .iter()
                .flat_map(|(&callee, observed)| {
                    observed.buckets.iter().map(move |(key, bucket)| {
                        (callee, observed, key, bucket)
                    })
                })
                .map(|(callee, observed, key, bucket)| {
                    let variant = &observed.variants[key[0].to_usize_or_max()];
                    polytime_core::json::json!({
                        "callee": callee,
                        "entry": self.name(callee),
                        "key": key,
                        "protocol": variant.protocol.name(),
                        "paths": variant
                            .paths
                            .iter()
                            .map(WordPath::json)
                            .collect::<Vec<_>>(),
                        "values": variant.values.iter().collect::<Vec<_>>(),
                        "geometry": variant.geometry.iter().collect::<Vec<_>>(),
                        "address_values": variant.address_values.iter().collect::<Vec<_>>(),
                        "addresses": variant
                            .addresses
                            .iter()
                            .collect::<Vec<_>>(),
                        "words": bucket.bucket.words,
                        "steps": bucket.bucket.trace.steps,
                        "evaluated": bucket.bucket.trace.evaluated,
                        "capture": bucket.capture.complete,
                        "stage": bucket.plan.stage,
                    })
                })
                .collect::<Vec<_>>(),
            Err(_) => return,
        };
        cache::store_warm_up(
            &self.bytes,
            &polytime_core::json::json!({"buckets": rows}),
            &self.profile_json(),
        );
    }

    /// The bound call of candidate `ordinal` that arrived at `stack` returned:
    /// a capture it left pending takes the bytes the call left.
    fn complete_pending(&self, ordinal: usize, stack: u64) {
        let Ok(mut observed) = self.observed.lock() else {
            return;
        };
        if !observed.pending.as_ref().is_some_and(|pending| {
            pending.ordinal == ordinal && pending.stack == stack
        }) {
            return;
        }
        let Some(pending) = observed.pending.take() else {
            return;
        };
        let mut after =
            Vec::with_capacity(pending.ranges.len() + pending.fresh.len());
        for &(output, port, address, bytes) in &pending.ranges {
            match guest_slice(
                core::ptr::with_exposed_provenance::<u8>(pending.memory),
                pending.capacity,
                address.to_signed(),
                bytes,
            ) {
                Ok(held) => after.push((output, port, held.to_vec())),
                Err(_) => return,
            }
        }
        // A fresh port's bytes lie where the call left the buffer's address;
        // a buffer inside another reads its address there once that one's
        // address is known.
        let mut addresses = vec![None::<u64>; pending.fresh.len()];
        for _ in 0..=pending.fresh.len() {
            for (index, &(_, at, _, pointer)) in
                pending.fresh.iter().enumerate()
            {
                if addresses[index].is_some() {
                    continue;
                }
                let at = match at {
                    FreshAt::Guest(at) => at,
                    FreshAt::Inside(container, offset) => {
                        match addresses.get(container).copied().flatten() {
                            Some(base) => base.wrapping_add(offset),
                            None => continue,
                        }
                    }
                };
                let Ok(word) = guest_slice(
                    core::ptr::with_exposed_provenance::<u8>(pending.memory),
                    pending.capacity,
                    at.to_signed(),
                    pointer.to_u64(),
                ) else {
                    return;
                };
                let mut address = [0u8; 8];
                address[..pointer].copy_from_slice(word);
                addresses[index] = Some(u64::from_le_bytes(address));
            }
        }
        for (&(port, _, bytes, _), address) in
            pending.fresh.iter().zip(&addresses)
        {
            let Some(address) = address else { return };
            match guest_slice(
                core::ptr::with_exposed_provenance::<u8>(pending.memory),
                pending.capacity,
                address.to_signed(),
                bytes,
            ) {
                Ok(held) => after.push((true, port, held.to_vec())),
                Err(_) => return,
            }
        }
        if let Some(bucket) = observed
            .callees
            .get_mut(&pending.callee)
            .and_then(|callee| callee.buckets.get_mut(&pending.key))
        {
            bucket.capture.after = after;
            bucket.capture.complete = true;
        }
    }

    /// The words of a live call along one variant's paths. Device-held bytes
    /// under an argument array word or a structure field come back first.
    fn live_words(
        &self,
        deployed: &Deployed,
        variant: &Variant,
        arrival: Arrival,
        memory: *mut u8,
        capacity: usize,
    ) -> Result<Option<Vec<u64>>, String> {
        let words_at = arrival.registers()[0];
        for _ in 0..=variant.paths.len() {
            let Some(words) = arrival.words(
                variant.protocol,
                &variant.paths,
                memory,
                capacity,
            ) else {
                return Ok(None);
            };
            if !self.lazy {
                return Ok(Some(words));
            }
            let mut dirty = self.dirty.lock().map_err(
                |_| "resident output state requires an available lock",
            )?;
            let held = crate::compiler::trace::locations(
                &variant.paths,
                &words,
                words_at,
            )
            .into_iter()
            .flatten()
            .map(|(at, bytes)| {
                (memory.expose_provenance().to_u64() + at, u64::from(bytes))
            })
            .filter(|&(at, bytes)| {
                dirty.iter().any(|output| {
                    at < output.address.saturating_add(output.bytes.to_u64())
                        && output.address < at + bytes
                })
            })
            .collect::<Vec<_>>();
            if held.is_empty() {
                return Ok(Some(words));
            }
            let mut resident = deployed
                .resident
                .lock()
                .map_err(|_| "resident executor requires an available lock")?;
            for (at, bytes) in held {
                self.materialize(
                    &mut dirty,
                    &mut **resident,
                    at,
                    bytes.to_usize_or_max(),
                )?;
            }
        }
        Err("argument words stay on the device".into())
    }

    fn establish_guest_memory(
        &self,
        memory: *mut u8,
        capacity: usize,
    ) -> Result<(), String> {
        if self.guest_base.load(Ordering::Acquire)
            == memory.expose_provenance().to_u64()
            && self.guest_bytes.load(Ordering::Acquire) == capacity
        {
            return Ok(());
        }
        let mut tables = self
            .page_tables
            .lock()
            .map_err(|_| "resident pages require an available lock")?;
        if self.guest_base.load(Ordering::Acquire)
            == memory.expose_provenance().to_u64()
            && self.guest_bytes.load(Ordering::Acquire) == capacity
        {
            return Ok(());
        }
        let mut dirty = self
            .dirty
            .lock()
            .map_err(|_| "resident output state requires an available lock")?;
        if !dirty.is_empty() {
            let deployed = self
                .deployed
                .get()
                .ok_or("resident outputs require a deployment")?;
            let mut resident = deployed
                .resident
                .lock()
                .map_err(|_| "resident executor requires an available lock")?;
            self.materialize(&mut dirty, &mut **resident, 0, usize::MAX)?;
            self.settle(&mut dirty, &mut **resident)?;
        }
        self.unseal(None);
        if let Ok(mut hot) = self.hot.lock() {
            hot.clear();
        }
        let count = capacity
            .checked_add(PAGE.to_usize_or_max() - 1)
            .ok_or("guest page count")?
            / PAGE.to_usize_or_max();
        if tables
            .active
            .as_ref()
            .is_none_or(|active| active.len() < count)
        {
            if let Some(active) = tables.active.take() {
                tables.retired.push(active);
            }
            tables.active = Some(Box::new(PageTable::new(count)));
        }
        let table = tables.active.as_ref().ok_or("resident page map")?;
        self.guest_bytes.store(capacity, Ordering::Release);
        self.page_count.store(count, Ordering::Release);
        self.table.store(
            core::ptr::from_ref::<PageTable>(table).cast_mut(),
            Ordering::Release,
        );
        self.page_pointer
            .store(table.starts.as_ptr().cast_mut(), Ordering::Release);
        self.guest_base
            .store(memory.expose_provenance().to_u64(), Ordering::Release);
        Ok(())
    }

    /// The guest memory the latest calls ran in leaves this execution: its
    /// sealed pages open, its watches, hot pages and host ranges go, and its
    /// page table retires, so the next call establishes its own memory.
    fn leave_guest_memory(&self) {
        self.unseal(None);
        if let Ok(mut hot) = self.hot.lock() {
            hot.clear();
        }
        if let Ok(mut ranges) = self.host_ranges.lock() {
            ranges.clear();
        }
        if let Ok(mut rides) = self.rides.lock() {
            rides.clear();
        }
        if let Ok(mut watched) = self.watched.lock() {
            watched.clear();
        }
        let Ok(mut tables) = self.page_tables.lock() else {
            return;
        };
        self.guest_base.store(0, Ordering::Release);
        self.guest_bytes.store(0, Ordering::Release);
        self.page_count.store(0, Ordering::Release);
        self.page_pointer
            .store(core::ptr::null_mut(), Ordering::Release);
        self.table.store(core::ptr::null_mut(), Ordering::Release);
        if let Some(active) = tables.active.take() {
            tables.retired.push(active);
        }
    }

    /// A deployment that serves nothing leaves: its device groups close and
    /// every guest page it touched opens.
    fn withdraw(&self) {
        if let Some(deployed) = self.deployed.get() {
            if let Ok(mut dirty) = self.dirty.lock() {
                dirty.clear();
            }
            if let Ok(mut resident) = deployed.resident.lock() {
                *resident = Box::new(Withdrawn);
            }
        }
        self.leave_guest_memory();
        if self.devices.swap(false, Ordering::AcqRel) {
            DEVICES.fetch_sub(1, Ordering::AcqRel);
        }
    }

    fn table(&self) -> Option<&PageTable> {
        let table = self.table.load(Ordering::Acquire);
        (!table.is_null()).then(|| unsafe { &*table })
    }

    /// Guest pages `[first, last)` of the host range `[address, address +
    /// bytes)`.
    fn pages_of(&self, address: u64, bytes: u64) -> Option<(usize, usize)> {
        let base = self.guest_base.load(Ordering::Acquire);
        let size = self.guest_bytes.load(Ordering::Acquire).to_u64();
        let start = address.checked_sub(base)?;
        let end = start.checked_add(bytes)?.min(size);
        (start < end).then(|| {
            (
                (start / PAGE).to_usize_or_max(),
                ((end - 1) / PAGE + 1).to_usize_or_max(),
            )
        })
    }

    fn change_pages(&self, output: DirtyOutput, add: bool) {
        let Some(table) = self.table() else { return };
        let Some((first, last)) =
            self.pages_of(output.address, output.bytes.to_u64())
        else {
            return;
        };
        let change = |count: &AtomicU32| {
            if add {
                count.fetch_add(1, Ordering::AcqRel);
            } else {
                count.fetch_sub(1, Ordering::AcqRel);
            }
        };
        for page in first..last.min(table.len()) {
            change(&table.cover[page]);
        }
        if let Some((origin, _)) = self.pages_of(output.port_base, 1)
            && let Some(count) = table.starts.get(origin)
        {
            change(count);
        }
        if let Ok(mut touched) = self.touched.lock() {
            touched.push((first, last));
        }
    }

    /// Open the closed pages of `[first, last)` for the runtime's own access;
    /// the next settle closes those that still hold device bytes.
    fn open_pages(&self, first: usize, last: usize, site: usize) -> bool {
        let Some(table) = self.table() else {
            return false;
        };
        let mut opened = false;
        let base = self.guest_base.load(Ordering::Acquire);
        let last = last.min(table.len());
        let mut page = first;
        while page < last {
            if table.state(page) == OPEN {
                page += 1;
                continue;
            }
            let start = page;
            let mut sealed = false;
            while page < last && table.state(page) != OPEN {
                sealed |= table.state(page) == SEALED;
                page += 1;
            }
            // A sealed page that opens loses its seal: its inputs take the
            // write scan at their next call.
            if sealed {
                self.lose_seal(start, page);
            }
            if protect::protect(base, start, page - start, OPEN, site) {
                table.set(start..page, OPEN);
                table.stamp(start..page);
            }
            opened = true;
            if let Ok(mut touched) = self.touched.lock() {
                touched.push((start, page));
            }
        }
        opened
    }

    /// Open every closed page of the host range `[address, address + bytes)`.
    fn open_span(&self, address: u64, bytes: u64, site: usize) {
        if let Some((first, last)) = self.pages_of(address, bytes) {
            self.open_pages(first, last, site);
        }
    }

    /// Open the first and last page of a host range whose inner pages hold
    /// no device record, where a neighbor's record closes it: a sealed page
    /// reads as it stands, so it keeps its seal and the seals of the inputs
    /// beside it.
    fn open_edges(&self, address: u64, bytes: u64) -> bool {
        let Some((first, last)) = self.pages_of(address, bytes) else {
            return false;
        };
        let closed = |page: usize| {
            self.table().is_some_and(|table| {
                page < table.len() && table.is_closed(page)
            })
        };
        let opened =
            closed(first) && self.open_pages(first, first + 1, protect::EDGE);
        (last > first + 1
            && closed(last - 1)
            && self.open_pages(last - 1, last, protect::EDGE))
            || opened
    }

    /// Close again every page the fault handler opened for a runtime
    /// operation that ended before its own settle.
    fn reclose(&self) -> Result<(), String> {
        if self.opened_count.load(Ordering::Acquire) == 0 {
            return Ok(());
        }
        let deployed = self
            .deployed
            .get()
            .ok_or("closed guest pages require a deployment")?;
        let mut dirty = self
            .dirty
            .lock()
            .map_err(|_| "resident output state requires an available lock")?;
        let mut resident = deployed
            .resident
            .lock()
            .map_err(|_| "resident executor requires an available lock")?;
        self.settle(&mut dirty, &mut **resident)
    }

    /// The single step over `page` ended: the page closes again while it
    /// holds device bytes.
    fn close_stepped(&self, page: usize) {
        let Some(table) = self.table() else { return };
        // The page closes after any runtime operation on the records (a
        // download into the page) ends: the step's thread holds none of
        // them.
        let _records = self.dirty.lock();
        if page < table.len()
            && table.covered(page)
            && table.state(page) == OPEN
        {
            table.set(page..page + 1, CLOSED);
            if !protect::protect(
                self.guest_base.load(Ordering::Acquire),
                page,
                1,
                CLOSED,
                protect::STEP,
            ) {
                table.set(page..page + 1, OPEN);
            }
        }
    }

    /// Whether no host write reached the input at `address` since its
    /// previous call: every page stayed closed or sealed since then.
    fn unwritten(&self, address: u64, bytes: u64) -> bool {
        let epoch = self.seal_epoch.load(Ordering::Acquire);
        let Ok(mut watched) = self.watched.lock() else {
            return false;
        };
        let Some(entry) = watched
            .get_mut(&address)
            .filter(|entry| entry.bytes == bytes)
        else {
            return false;
        };
        // Pages open at the watch read as written.
        if !entry.open.is_empty() {
            return false;
        }
        if entry.epoch == epoch {
            return true;
        }
        let (Some(table), Some((first, last))) =
            (self.table(), self.pages_of(address, bytes))
        else {
            return false;
        };
        // Every seal lost since the entry's epoch lies off its pages: the
        // pages stay sealed.
        if entry.epoch != u64::MAX
            && crate::offload::settings().seal_log
            && self.seal_log.clear_of(entry.epoch, epoch, first, last)
        {
            entry.epoch = epoch;
            return true;
        }
        match table.kept(first..last.min(table.len()), entry.seq) {
            Some(sealed) => {
                if sealed {
                    entry.epoch = epoch;
                }
                true
            }
            None => false,
        }
    }

    /// Byte ranges of the watched input at `address` whose pages opened since
    /// its previous call; `None` for an input outside the watch.
    fn written_ranges(
        &self,
        address: u64,
        bytes: u64,
    ) -> Option<Vec<(u64, u64)>> {
        let (seq, open) = self
            .watched
            .lock()
            .ok()?
            .get(&address)
            .filter(|entry| entry.bytes == bytes)
            .map(|entry| (entry.seq, entry.open.clone()))?;
        let (table, (first, last)) =
            (self.table()?, self.pages_of(address, bytes)?);
        let base = self.guest_base.load(Ordering::Acquire);
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        for page in first..last.min(table.len()) {
            let held_open =
                open.iter().any(|&(start, end)| start <= page && page < end);
            if !held_open
                && table.state(page) != OPEN
                && table.opened_at[page].load(Ordering::Acquire) <= seq
            {
                continue;
            }
            let start = (base + page.to_u64() * PAGE).saturating_sub(address);
            let end = (base + (page.to_u64() + 1) * PAGE - address).min(bytes);
            match ranges.last_mut() {
                Some(last) if last.1 == start => last.1 = end,
                _ => ranges.push((start, end)),
            }
        }
        Some(ranges)
    }

    /// Record a host-held input at the end of its call: watched while every
    /// page is closed or sealed.
    fn watch(&self, address: u64, bytes: u64, seq: u64) {
        let (Some(table), Some((first, last))) =
            (self.table(), self.pages_of(address, bytes))
        else {
            return;
        };
        let Ok(mut watched) = self.watched.lock() else {
            return;
        };
        // An input with pages open still takes its watch, those pages
        // marked: its next call compares them and the pages opened since
        // `seq` alone (`written_ranges`).
        let last = last.min(table.len());
        let mut open: Vec<(usize, usize)> = Vec::new();
        for page in first..last {
            if table.state(page) != OPEN
                && table.opened_at[page].load(Ordering::Acquire) <= seq
            {
                continue;
            }
            match open.last_mut() {
                Some(range) if range.1 == page => range.1 = page + 1,
                _ => open.push((page, page + 1)),
            }
        }
        let epoch = match (open.is_empty(), table.kept(first..last, seq)) {
            (true, Some(true)) => self.seal_epoch.load(Ordering::Acquire),
            _ => u64::MAX,
        };
        watched.insert(
            address,
            Watched {
                bytes,
                seq,
                epoch,
                open,
            },
        );
    }

    /// The page table's open sequence now.
    fn open_mark(&self) -> u64 {
        self.table()
            .map_or(0, |table| table.open_seq.load(Ordering::Acquire))
    }

    /// Seal the open pages of one read-only input that hold no device
    /// record; a write to them then faults once.
    fn seal(&self, address: u64, bytes: u64) {
        let (Some(table), Some((first, last))) =
            (self.table(), self.pages_of(address, bytes))
        else {
            return;
        };
        let base = self.guest_base.load(Ordering::Acquire);
        let last = last.min(table.len());
        let mut page = first;
        while page < last {
            if table.state(page) != OPEN || table.covered(page) {
                page += 1;
                continue;
            }
            let start = page;
            while page < last
                && table.state(page) == OPEN
                && !table.covered(page)
            {
                page += 1;
            }
            table.set(start..page, SEALED);
            if !protect::protect(
                base,
                start,
                page - start,
                SEALED,
                protect::SEAL,
            ) {
                table.set(start..page, OPEN);
            }
        }
    }

    /// Open the sealed pages of every watched input that meets the host
    /// range `[start, end)`; `None` opens all of them.
    fn unseal(&self, range: Option<(u64, u64)>) {
        let Some(table) = self.table() else { return };
        let base = self.guest_base.load(Ordering::Acquire);
        let Ok(mut watched) = self.watched.lock() else {
            return;
        };
        let mut opened = false;
        watched.retain(|&address, entry| {
            let meets = range.is_none_or(|(start, end)| {
                address < end && start < address.saturating_add(entry.bytes)
            });
            if !meets {
                return true;
            }
            if let Some((first, last)) = self.pages_of(address, entry.bytes) {
                let last = last.min(table.len());
                let mut page = first;
                while page < last {
                    if table.state(page) != SEALED {
                        page += 1;
                        continue;
                    }
                    let start = page;
                    while page < last && table.state(page) == SEALED {
                        page += 1;
                    }
                    opened = true;
                    self.seal_log.record(
                        self.seal_epoch.load(Ordering::Acquire) + 1,
                        start,
                        page,
                    );
                    if protect::protect(
                        base,
                        start,
                        page - start,
                        OPEN,
                        protect::SEAL,
                    ) {
                        table.set(start..page, OPEN);
                        table.stamp(start..page);
                    }
                }
            }
            false
        });
        if opened {
            self.seal_epoch.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Sealed pages `[first, last)` lose their seal: the epoch advances and
    /// the log keeps their range.
    fn lose_seal(&self, first: usize, last: usize) {
        let epoch = self.seal_epoch.fetch_add(1, Ordering::AcqRel) + 1;
        self.seal_log.record(epoch, first, last);
    }

    /// Close every touched page that holds device bytes and open every
    /// touched page that holds none. A page the kernel declines to close
    /// brings its device bytes back.
    fn settle(
        &self,
        dirty: &mut Vec<DirtyOutput>,
        resident: &mut dyn ResidentExecution,
    ) -> Result<(), String> {
        if !self.lazy {
            return Ok(());
        }
        while let Some((address, bytes)) = self.resync(dirty) {
            self.materialize(dirty, resident, address, bytes)?;
        }
        Ok(())
    }

    /// Apply the protection the counters ask for over the touched pages, and
    /// answer the first run the kernel declined to close.
    fn resync(&self, dirty: &[DirtyOutput]) -> Option<(u64, usize)> {
        let table = self.table()?;
        let base = self.guest_base.load(Ordering::Acquire);
        let mut touched = self.touched.lock().ok()?;
        let opened = self.opened_count.swap(0, Ordering::AcqRel);
        for slot in &self.opened[..opened.min(OPENED_SLOTS)] {
            let page = slot.load(Ordering::Acquire);
            touched.push((page, page + 1));
        }
        if opened > OPENED_SLOTS {
            for record in dirty {
                if let Some(pages) =
                    self.pages_of(record.address, record.bytes.to_u64())
                {
                    touched.push(pages);
                }
            }
        }
        if touched.is_empty() {
            return None;
        }
        touched.sort_unstable();
        let mut declined = None;
        let mut cursor = 0;
        for &(first, last) in touched.iter() {
            let (first, last) = (first.max(cursor), last.min(table.len()));
            if first >= last {
                continue;
            }
            cursor = last;
            // Pages that end open meet the guest: they carry a fresh stamp.
            let mut open_from = None;
            for page in first..=last {
                let open = page < last && !table.covered(page);
                match (open, open_from) {
                    (true, None) => open_from = Some(page),
                    (false, Some(start)) => {
                        table.stamp(start..page);
                        open_from = None;
                    }
                    _ => {}
                }
            }
            let mut page = first;
            while page < last {
                let (want, have) = (table.covered(page), table.is_closed(page));
                if want == have {
                    page += 1;
                    continue;
                }
                let start = page;
                let mut sealed = false;
                while page < last
                    && table.covered(page) == want
                    && table.is_closed(page) == have
                {
                    sealed |= table.state(page) == SEALED;
                    page += 1;
                }
                // A sealed page that closes loses its seal.
                if sealed {
                    self.lose_seal(start, page);
                }
                if want {
                    table.set(start..page, CLOSED);
                    if !protect::protect(
                        base,
                        start,
                        page - start,
                        CLOSED,
                        protect::SETTLE_CLOSE,
                    ) {
                        table.set(start..page, OPEN);
                        if declined.is_none() {
                            declined = Some((
                                base + start.to_u64() * PAGE,
                                (page - start) * PAGE.to_usize_or_max(),
                            ));
                        }
                    }
                } else if protect::protect(
                    base,
                    start,
                    page - start,
                    OPEN,
                    protect::SETTLE_OPEN,
                ) {
                    table.set(start..page, OPEN);
                }
            }
        }
        touched.clear();
        declined
    }

    /// One fault at host address `address`: the records on its page come
    /// back and the page opens. `None` for an address outside the closed
    /// pages of this execution.
    fn resolve_fault(
        &self,
        address: u64,
        site: u64,
        context: *mut core::ffi::c_void,
    ) -> Option<protect::Fault> {
        if !self.lazy {
            return None;
        }
        let table = self.table()?;
        let (page, _) = self.pages_of(address, 1)?;
        if page >= table.len() {
            return None;
        }
        let base = self.guest_base.load(Ordering::Acquire);
        match table.state(page) {
            CLOSED => protect::settled(),
            // Pages close in the table before the kernel and open in the
            // kernel before the table: an open page faulted while it was
            // closed, and the access runs again.
            OPEN => {
                return protect::reopened(address)
                    .then_some(protect::Fault::Resolved);
            }
            SEALED => {
                // A write reaches a read-only input: the page opens and the
                // inputs on it observe the write at their next call.
                if !protect::protect(base, page, 1, OPEN, protect::FAULT) {
                    return Some(protect::Fault::Failed);
                }
                table.set(page..page + 1, OPEN);
                table.stamp(page..page + 1);
                self.lose_seal(page, page + 1);
                return Some(protect::Fault::Resolved);
            }
            _ => return None,
        }
        if protect::busy() {
            // The runtime reads or writes host bytes it owns this call.
            if !protect::protect(base, page, 1, OPEN, protect::FAULT) {
                return Some(protect::Fault::Failed);
            }
            table.set(page..page + 1, OPEN);
            table.stamp(page..page + 1);
            let slot = self.opened_count.fetch_add(1, Ordering::AcqRel);
            if let Some(entry) = self.opened.get(slot) {
                entry.store(page, Ordering::Release);
            }
            protect::OPENS.fetch_add(1, Ordering::Relaxed);
            return Some(protect::Fault::Resolved);
        }
        let _busy = Busy::enter();
        let started = protect::tracing().then(std::time::Instant::now);
        protect::FAULTS.fetch_add(1, Ordering::Relaxed);
        let resolved = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
            || -> Result<bool, String> {
                let deployed = self
                    .deployed
                    .get()
                    .ok_or("closed guest pages require a deployment")?;
                let mut dirty = self.dirty.lock().map_err(
                    |_| "resident output state requires an available lock",
                )?;
                let mut resident = deployed.resident.lock().map_err(
                    |_| "resident executor requires an available lock",
                )?;
                let start = base + page.to_u64() * PAGE;
                let on_page = dirty
                    .iter()
                    .filter(|held| {
                        held.address < start + PAGE
                            && start
                                < held
                                    .address
                                    .saturating_add(held.bytes.to_u64())
                    })
                    .copied()
                    .collect::<Vec<_>>();
                let inside = on_page.iter().any(|held| {
                    held.address <= address
                        && address
                            < held.address.saturating_add(held.bytes.to_u64())
                });
                if !inside {
                    protect::SHARED.fetch_add(1, Ordering::Relaxed);
                    self.heat(page);
                }
                // An access that reaches no record byte runs as one step over
                // the opened page; the page's device bytes stay
                // on the device. A fault inside a page reports
                // the access's first byte; at a page start the
                // access begins on the page before at times.
                let width = unsafe { protect::access_width(context) };
                let near = width.is_none_or(|width| {
                    let reach = if address.is_multiple_of(PAGE) {
                        address.saturating_sub(width - 1)
                    } else {
                        address
                    };
                    on_page.iter().any(|held| {
                        held.address < address.saturating_add(width)
                            && reach
                                < held
                                    .address
                                    .saturating_add(held.bytes.to_u64())
                    })
                });
                let now = self.calls.load(Ordering::Relaxed) + 1;
                let budget = !near && table.take_step(page, now);
                let reason = if inside {
                    0
                } else if near {
                    1
                } else if !budget {
                    2
                } else {
                    3
                };
                protect::REASONS[reason].fetch_add(1, Ordering::Relaxed);
                if budget
                    && protect::protect(base, page, 1, OPEN, protect::STEP)
                {
                    table.set(page..page + 1, OPEN);
                    table.stamp(page..page + 1);
                    if unsafe { protect::step(context, self, page) } {
                        if protect::tracing() {
                            self.trace_step(page, address, site, &on_page);
                        }
                        return Ok(true);
                    }
                    table.set(page..page + 1, CLOSED);
                    if !protect::protect(base, page, 1, CLOSED, protect::STEP) {
                        table.set(page..page + 1, OPEN);
                    }
                }
                if protect::tracing() {
                    let count = protect::FAULTS.load(Ordering::Relaxed);
                    if count <= 600 {
                        ::wasm_direct_core::tracing::info!(
                            "Polytime host visibility fault {count}: address \
                             {address:#x} instruction {site:#x} inside \
                             {inside} page records {:?}",
                            on_page
                                .iter()
                                .map(|held| (
                                    held.port_base,
                                    held.address,
                                    held.bytes,
                                    held.stage,
                                    held.port,
                                    held.input
                                ))
                                .collect::<Vec<_>>()
                        );
                    }
                }
                // The guest reads an output this call left on the device: later
                // calls of its stage bring that port back at once.
                if inside && let Ok(mut read) = self.read_outputs.lock() {
                    for held in on_page.iter().filter(|held| {
                        !held.input
                            && held.address <= address
                            && address
                                < held
                                    .address
                                    .saturating_add(held.bytes.to_u64())
                    }) {
                        read.insert((held.stage, held.port));
                    }
                }
                self.materialize(
                    &mut dirty,
                    &mut **resident,
                    start,
                    PAGE.to_usize_or_max(),
                )?;
                self.settle(&mut dirty, &mut **resident)?;
                if table.is_closed(page) {
                    if !protect::protect(base, page, 1, OPEN, protect::FAULT) {
                        return Err("the kernel keeps the page closed".into());
                    }
                    table.set(page..page + 1, OPEN);
                    table.stamp(page..page + 1);
                }
                Ok(false)
            },
        ));
        if let Some(started) = started {
            protect::FAULT_NANOS.fetch_add(
                u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX),
                Ordering::Relaxed,
            );
        }
        match resolved {
            Ok(Ok(_)) => Some(protect::Fault::Resolved),
            Ok(Err(error)) => {
                ::wasm_direct_core::tracing::warn!(
                    "Polytime host visibility fault at {address:#x}: {error}"
                );
                Some(protect::Fault::Failed)
            }
            Err(_) => Some(protect::Fault::Failed),
        }
    }

    /// Device bytes the guest is about to write in full stay on the device
    /// unread: their dirty records go, and their tensors' host records stop
    /// standing for the device. Records the range covers in part come back.
    fn overwrite(
        &self,
        dirty: &mut Vec<DirtyOutput>,
        resident: &mut dyn ResidentExecution,
        address: u64,
        bytes: usize,
    ) -> Result<(), String> {
        let end = address.saturating_add(bytes.to_u64());
        let mut index = 0;
        let mut replaced = Vec::new();
        while index < dirty.len() {
            let held = dirty[index];
            let stop = held.address.saturating_add(held.bytes.to_u64());
            if address <= held.address && stop <= end {
                self.change_pages(held, false);
                dirty.swap_remove(index);
                replaced.push(held.port_base);
            } else {
                index += 1;
            }
        }
        replaced.sort_unstable();
        replaced.dedup();
        for identity in replaced {
            // The tensor's other device-held pieces come back while its
            // allocation still stands for them; then the allocation stops.
            while let Some(piece) = dirty
                .iter()
                .find(|held| held.port_base == identity)
                .copied()
            {
                self.materialize(dirty, resident, piece.address, piece.bytes)?;
            }
            resident.invalidate(identity);
        }
        self.materialize(dirty, resident, address, bytes)
    }

    /// The allocation the guest returns to its allocator at `address` is
    /// dead: the device records of the tensor that starts there, and every
    /// record `[address, address + bytes)` covers, drop in place, and those
    /// tensors' host records stop standing for the device.
    fn release(
        &self,
        dirty: &mut Vec<DirtyOutput>,
        resident: &mut dyn ResidentExecution,
        address: u64,
        bytes: usize,
    ) -> Result<(), String> {
        let end = address.saturating_add(bytes.to_u64());
        let mut index = 0;
        let mut released = Vec::new();
        while index < dirty.len() {
            let held = dirty[index];
            if held.port_base == address
                || (address <= held.address
                    && held.address.saturating_add(held.bytes.to_u64()) <= end)
            {
                self.change_pages(held, false);
                dirty.swap_remove(index);
                released.push(held.port_base);
            } else {
                index += 1;
            }
        }
        released.sort_unstable();
        released.dedup();
        for identity in released {
            while let Some(piece) = dirty
                .iter()
                .find(|held| held.port_base == identity)
                .copied()
            {
                self.materialize(dirty, resident, piece.address, piece.bytes)?;
            }
            resident.retire(identity);
        }
        // The allocator takes the range back through its boundary words: the
        // chunk header below `address` and the header of the chunk from
        // `end` on. A page there that another record keeps closed brings
        // that record's bytes back now, so those words take no single step.
        if let Some(table) = self.table() {
            let base = self.guest_base.load(Ordering::Acquire);
            for word in [address.saturating_sub(ALLOCATOR_HEADER), end] {
                if let Some((page, _)) = self.pages_of(word, ALLOCATOR_HEADER)
                    && page < table.len()
                    && table.is_closed(page)
                {
                    self.materialize(
                        dirty,
                        resident,
                        base + page.to_u64() * PAGE,
                        PAGE.to_usize_or_max(),
                    )?;
                }
            }
        }
        Ok(())
    }

    /// Bring back every device-held byte of `[address, address + bytes)`,
    /// widened to the records' rows, in one submission; `usize::MAX` bytes
    /// names every record. The record pieces on pages the guest touched
    /// beside device bytes ([`Execution::hot`]) ride along in the same
    /// submission, so those pages open before the guest reaches them again.
    fn materialize(
        &self,
        dirty: &mut Vec<DirtyOutput>,
        resident: &mut dyn ResidentExecution,
        address: u64,
        bytes: usize,
    ) -> Result<(), String> {
        if bytes == 0 || dirty.is_empty() {
            return Ok(());
        }
        let whole = bytes == usize::MAX;
        let end = address.saturating_add(bytes.to_u64());
        let mut segments = Vec::new();
        for (index, output) in dirty.iter().enumerate() {
            let stop = output.address.saturating_add(output.bytes.to_u64());
            if !whole && (address >= stop || output.address >= end) {
                continue;
            }
            let (mut begin, mut finish) = if whole {
                (output.address, stop)
            } else {
                (address.max(output.address), end.min(stop))
            };
            if !whole {
                let row = output.row_bytes.to_u64();
                let relative = begin
                    .checked_sub(output.port_base)
                    .ok_or("resident row start")?;
                begin = output.port_base + (relative / row) * row;
                let relative = finish
                    .checked_sub(output.port_base)
                    .ok_or("resident row end")?;
                let remainder = relative % row;
                if remainder != 0 {
                    finish = finish
                        .checked_add(row - remainder)
                        .ok_or("resident row extent")?;
                }
                begin = begin.max(output.address);
                finish = finish.min(stop);
            }
            segments.push((index, begin, finish));
        }
        if segments.is_empty() {
            return Ok(());
        }
        if !whole {
            let base = self.guest_base.load(Ordering::Acquire);
            let hot =
                self.hot.lock().map(|hot| hot.clone()).unwrap_or_default();
            let tracing = protect::tracing();
            for page in hot {
                let (start, stop) = (
                    base + page.to_u64() * PAGE,
                    base + (page.to_u64() + 1) * PAGE,
                );
                for (index, output) in dirty.iter().enumerate() {
                    let (begin, finish) = (
                        output.address.max(start),
                        output
                            .address
                            .saturating_add(output.bytes.to_u64())
                            .min(stop),
                    );
                    if begin < finish {
                        segments.push((index, begin, finish));
                        if tracing {
                            self.note_ride(page, output, finish - begin);
                        }
                    }
                }
            }
        }
        // One segment per record and contiguous range.
        segments.sort_unstable();
        let mut merged: Vec<(usize, u64, u64)> =
            Vec::with_capacity(segments.len());
        for (index, begin, finish) in segments {
            match merged.last_mut() {
                Some(last) if last.0 == index && begin <= last.2 => {
                    last.2 = last.2.max(finish)
                }
                _ => merged.push((index, begin, finish)),
            }
        }
        let mut pieces = Vec::with_capacity(merged.len());
        for &(index, begin, finish) in &merged {
            let output = dirty[index];
            // The download writes these pages in place.
            self.open_span(begin, finish - begin, protect::MATERIALIZE);
            self.forget(begin, finish - begin);
            pieces.push(Piece {
                stage: output.stage,
                port: output.port,
                identity: output.port_base,
                input: output.input,
                bytes: core::ptr::with_exposed_provenance_mut(
                    output.port_base.to_usize_or_max(),
                ),
                size: output.port_bytes,
                offset: begin
                    .checked_sub(output.port_base)
                    .ok_or("resident output offset")?,
                length: finish - begin,
            });
        }
        resident.download_pieces(&pieces)?;
        // What each record keeps: its range less its segments.
        let mut kept = Vec::new();
        let mut at = merged.len();
        while at > 0 {
            let index = merged[at - 1].0;
            let mut first = at - 1;
            while first > 0 && merged[first - 1].0 == index {
                first -= 1;
            }
            let output = dirty.swap_remove(index);
            self.change_pages(output, false);
            let mut cursor = output.address;
            let stop = output.address.saturating_add(output.bytes.to_u64());
            for &(_, begin, finish) in &merged[first..at] {
                if cursor < begin {
                    kept.push(DirtyOutput {
                        address: cursor,
                        bytes: (begin - cursor).to_usize_or_max(),
                        ..output
                    });
                }
                cursor = cursor.max(finish);
            }
            if cursor < stop {
                kept.push(DirtyOutput {
                    address: cursor,
                    bytes: (stop - cursor).to_usize_or_max(),
                    ..output
                });
            }
            at = first;
        }
        for piece in kept {
            self.change_pages(piece, true);
            dirty.push(piece);
        }
        Ok(())
    }

    /// Host bytes `[address, address + bytes)` change under the runtime:
    /// watched inputs over them stop standing for their device copies.
    fn forget(&self, address: u64, bytes: u64) {
        let end = address.saturating_add(bytes);
        if let Ok(mut watched) = self.watched.lock() {
            watched.retain(|&start, entry| {
                end <= start || start.saturating_add(entry.bytes) <= address
            });
        }
    }

    /// `--polytime-host-visibility-trace`: one line per stepped guest access
    /// (guest offsets, the faulting instruction's object and offset, the
    /// records on its page).
    fn trace_step(
        &self,
        page: usize,
        address: u64,
        site: u64,
        on_page: &[DirtyOutput],
    ) {
        let count = protect::STEPS.load(Ordering::Relaxed);
        if count > TRACED_STEPS {
            return;
        }
        let mut info = core::mem::MaybeUninit::<polytime_core::linux_abi::Dl_info>::zeroed();
        let name = |text: *const polytime_core::linux_abi::c_char| {
            if text.is_null() {
                String::new()
            } else {
                unsafe { std::ffi::CStr::from_ptr(text) }
                    .to_string_lossy()
                    .into_owned()
            }
        };
        let (object, offset, symbol) = if unsafe {
            polytime_core::linux_abi::dladdr(
                core::ptr::with_exposed_provenance(site.to_usize_or_max()),
                info.as_mut_ptr(),
            )
        } != 0
        {
            let info = unsafe { info.assume_init() };
            (
                name(info.dli_fname),
                site.wrapping_sub(info.dli_fbase.addr().to_u64()),
                name(info.dli_sname),
            )
        } else {
            (String::new(), site, String::new())
        };
        let base = self.guest_base.load(Ordering::Acquire);
        ::wasm_direct_core::tracing::info!(
            "Polytime host visibility step {count}: answer {} call {} page \
             {page} guest {:#x} instruction {object}+{offset:#x} {symbol} \
             records {:?}",
            self.answers.load(Ordering::Relaxed),
            self.calls.load(Ordering::Relaxed),
            address.wrapping_sub(base),
            on_page
                .iter()
                .map(|held| (
                    held.port_base.wrapping_sub(base),
                    held.address.wrapping_sub(base),
                    held.bytes,
                    held.stage,
                    held.port,
                    held.input
                ))
                .collect::<Vec<_>>()
        );
    }

    /// One record piece on hot `page` rides along with a D2H.
    fn note_ride(&self, page: usize, output: &DirtyOutput, bytes: u64) {
        if let Ok(mut rides) = self.rides.lock() {
            let entry = rides
                .entry((page, output.stage, output.port, output.input))
                .or_insert((0, 0));
            entry.0 += 1;
            entry.1 += bytes;
        }
    }

    /// `--polytime-host-visibility-trace`: the hot pages and the record pieces
    /// that rode along during the answered work.
    fn trace_hot(&self, answer: u64) {
        let hot = self.hot.lock().map(|hot| hot.clone()).unwrap_or_default();
        let rides = self
            .rides
            .lock()
            .map(|mut rides| core::mem::take(&mut *rides))
            .unwrap_or_default();
        let (count, bytes) =
            rides.values().fold((0, 0), |(count, bytes), held| {
                (count + held.0, bytes + held.1)
            });
        ::wasm_direct_core::tracing::info!(
            "Polytime hot pages after answer {answer}: {} pages {hot:?}; \
             {count} riding pieces, {bytes} B; by (page, stage, port, input): \
             {:?}",
            hot.len(),
            rides.iter().collect::<Vec<_>>()
        );
    }

    /// A guest access on `page` met device bytes beside the bytes it named.
    fn heat(&self, page: usize) {
        if let Ok(mut hot) = self.hot.lock()
            && hot.binary_search(&page).is_err()
        {
            if hot.len() >= HOT_PAGES {
                hot.remove(0);
            }
            let position =
                hot.binary_search(&page).unwrap_or_else(|position| position);
            hot.insert(position, page);
        }
    }
}

unsafe extern "C" fn resident_host_access(
    context: *const CallContext,
    address: u64,
    bytes: u64,
) -> u64 {
    let trapped = || {
        u64::from(
            polytime_machine_host::NativeMachine::default().status_trapped,
        )
    };
    if context.is_null() {
        return trapped();
    }
    let execution = unsafe { &(*context).execution };
    // Device bytes exist only behind a deployment.
    if execution.deployed.get().is_none() {
        return 0;
    }
    let _busy = Busy::enter();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut dirty = execution
            .dirty
            .lock()
            .map_err(|_| "resident output state requires an available lock")?;
        if dirty.is_empty() {
            return Ok::<(), String>(());
        }
        let deployed = execution
            .deployed
            .get()
            .ok_or("resident outputs require a deployment")?;
        let mut resident = deployed
            .resident
            .lock()
            .map_err(|_| "resident executor requires an available lock")?;
        // Bit 63 marks a range the guest writes in full before reading it,
        // bit 62 a range the guest returns to its allocator, bit 61 the end
        // of a bulk copy or fill, bit 60 a bulk range that stays open for the
        // copy or fill that follows; u64::MAX names the whole guest memory.
        let length =
            usize::try_from(bytes & ((1 << 60) - 1)).unwrap_or(usize::MAX);
        let bulk = bytes != u64::MAX && bytes >> 60 & 1 == 1;
        if bytes == u64::MAX {
            execution.materialize(
                &mut dirty,
                &mut **resident,
                0,
                usize::MAX,
            )?;
        } else if bytes >> 61 & 1 == 1 {
        } else if bytes >> 63 == 1 {
            execution.overwrite(
                &mut dirty,
                &mut **resident,
                address,
                length,
            )?;
            execution.forget(address, length.to_u64());
        } else if bytes >> 62 & 1 == 1 {
            execution.release(&mut dirty, &mut **resident, address, length)?;
        } else {
            execution.materialize(
                &mut dirty,
                &mut **resident,
                address,
                length,
            )?;
        }
        if bulk {
            // The copy or fill touches only this range, which holds no
            // record now: its pages stay open until the done gate.
            execution.open_span(address, length.to_u64(), protect::BULK);
            return Ok(());
        }
        execution.settle(&mut dirty, &mut **resident)
    }));
    match result {
        Ok(Ok(())) => 0,
        Ok(Err(error)) => {
            ::wasm_direct_core::tracing::warn!("resident host access: {error}");
            trapped()
        }
        Err(_) => trapped(),
    }
}

fn read_words(
    memory: *const u8,
    capacity: usize,
    at: u64,
    count: usize,
) -> Result<Vec<u64>, String> {
    let at = usize::try_from(at)
        .map_err(|_| "argument array address exceeds host width")?;
    if at >= capacity {
        return Err("argument array lies outside guest memory".into());
    }
    let count = count.min((capacity - at) / 8);
    Ok((0..count)
        .map(|index| unsafe {
            memory.add(at + index * 8).cast::<u64>().read_unaligned()
        })
        .collect())
}

fn guest_slice<'a>(
    memory: *const u8,
    capacity: usize,
    address: i64,
    bytes: u64,
) -> Result<&'a [u8], String> {
    let start = usize::try_from(address)
        .map_err(|_| "guest range starts below guest memory")?;
    let bytes =
        usize::try_from(bytes).map_err(|_| "guest range exceeds host width")?;
    if start.checked_add(bytes).is_none_or(|end| end > capacity) {
        return Err(format!(
            "guest range {address:#x}+{bytes} leaves guest memory"
        ));
    }
    Ok(unsafe { std::slice::from_raw_parts(memory.add(start), bytes) })
}

/// Guest address of one port of a call: the lead word's value plus the
/// port start.
fn port_address(words: &[u64], port: &crate::compiler::trace::PortPlan) -> i64 {
    words[port.words[0].0.to_usize()].to_signed() + port.start
}

/// Whether candidate `outer` encloses candidate `inner`: the closure of
/// `outer` holds the record of `inner`, and the closure of `inner` leaves the
/// record of `outer` out.
fn encloses(execution: &Execution, outer: usize, inner: usize) -> bool {
    let holds = |ordinal: usize, record: Option<&u32>| {
        record.is_some_and(|record| {
            execution
                .closures
                .get(ordinal)
                .is_some_and(|closure| closure.binary_search(record).is_ok())
        })
    };
    let records = &execution.profile.records;
    outer != inner
        && holds(outer, records.get(inner))
        && !holds(inner, records.get(outer))
}

/// A stop of candidate `ordinal` whose cause lies in the rows it computes
/// ([`ENCLOSED_STOPS`]) stops every candidate enclosing it as well: each of
/// them, untraced so far, takes the verdict and keeps its CPU body.
fn enclose_stop(
    execution: &Execution,
    callees: &mut BTreeMap<u32, CalleeObserved>,
    ordinal: usize,
    reason: &str,
) {
    if !ENCLOSED_STOPS.iter().any(|words| reason.contains(words)) {
        return;
    }
    let records = &execution.profile.records;
    let Some(&record) = records.get(ordinal) else {
        return;
    };
    for outer in (0..records.len()).filter(|&outer| {
        execution.profile.selected(outer) && encloses(execution, outer, ordinal)
    }) {
        let callee = callees.entry(records[outer]).or_default();
        if callee.failure.is_none() && callee.buckets.is_empty() {
            ::wasm_direct_core::tracing::info!(
                "Polytime callee {} keeps its CPU body: it encloses callee \
                 {record}, whose stop holds inside it",
                records[outer]
            );
            callee.failure =
                Some(format!("enclosed callee {record}: {reason}"));
        }
    }
}

/// Changed call-data words, the words that move by one amount counted
/// once: a position moves the extents and offsets it sets by its own step,
/// so one runtime word counts once, while a word that moves by another
/// amount (a token id beside the position) counts apart. Operator geometry
/// stays in the full bucket key and its guards, while shape changes take
/// their own device plans.
fn value_changes(first: &[u64], second: &[u64], variant: &Variant) -> usize {
    let mut moves = variant
        .values
        .iter()
        .zip(first.iter().skip(1).zip(second.iter().skip(1)))
        .filter(|(word, (a, b))| {
            !variant.geometry.contains(*word)
                && !variant.address_values.contains(*word)
                && a != b
        })
        .map(|(_, (a, b))| b.wrapping_sub(*a))
        .collect::<Vec<_>>();
    moves.sort_unstable();
    moves.dedup();
    moves.len()
}

/// Whether a held bucket of `key`'s variant and length takes `key`'s
/// geometry words and other values: the calls move other data at one
/// shape, such as a token id at one position, so the key carries call data.
fn repeated_geometry(callee: &CalleeObserved, key: &[u64]) -> bool {
    let Some(variant) = key
        .first()
        .and_then(|&ordinal| usize::try_from(ordinal).ok())
        .and_then(|ordinal| callee.variants.get(ordinal))
    else {
        return false;
    };
    callee
        .buckets
        .keys()
        .filter(|held| held.len() == key.len() && held.first() == key.first())
        .any(|held| {
            variant
                .values
                .iter()
                .zip(held.iter().skip(1).zip(key.iter().skip(1)))
                .all(|(word, (a, b))| {
                    !variant.geometry.contains(word) || a == b
                })
                && value_changes(held, key, variant) > 0
        })
}

/// The fewest changed call-data words from a held bucket of this variant
/// and length.
fn differing_values(callee: &CalleeObserved, key: &[u64]) -> Option<usize> {
    let variant = callee.variants.get(usize::try_from(*key.first()?).ok()?)?;
    callee
        .buckets
        .keys()
        .filter(|held| held.len() == key.len() && held.first() == key.first())
        .map(|held| value_changes(held, key, variant))
        .min()
}

/// The shape families of the held buckets of `key`'s variant and length:
/// buckets joined where two carry at most one changed call-data word.
/// Operator geometry takes its own plan inside the family.
fn families(callee: &CalleeObserved, key: &[u64]) -> usize {
    let Some(variant) = key
        .first()
        .and_then(|&ordinal| usize::try_from(ordinal).ok())
        .and_then(|ordinal| callee.variants.get(ordinal))
    else {
        return 0;
    };
    let held = callee
        .buckets
        .keys()
        .filter(|held| held.len() == key.len() && held.first() == key.first())
        .collect::<Vec<_>>();
    let mut family = (0..held.len()).collect::<Vec<_>>();
    let root = |family: &mut Vec<usize>, mut at: usize| {
        while family[at] != at {
            family[at] = family[family[at]];
            at = family[at];
        }
        at
    };
    for (first, a) in held.iter().enumerate() {
        for (second, b) in held.iter().enumerate().skip(first + 1) {
            if value_changes(a, b, variant) <= 1 {
                let (one, two) =
                    (root(&mut family, first), root(&mut family, second));
                family[one] = two;
            }
        }
    }
    (0..held.len())
        .filter(|&at| root(&mut family, at) == at)
        .count()
}

/// The callee keeps its CPU body: its buckets differ in `differing` value
/// words. Its buckets leave the plan and the calls inside it take their own
/// observation: the constants its calls named first leave the warm-up's
/// list, and the calls inside it name them again as tasks of their own.
/// Answers that no plan covers the call.
fn yields(
    callee: &mut CalleeObserved,
    record: u32,
    differing: usize,
    constants: &mut Vec<(u64, u64, u64)>,
    named: &mut BTreeMap<u64, u64>,
) -> bool {
    ::wasm_direct_core::tracing::warn!(
        "Polytime callee {record} keeps its CPU body and leaves its bound \
         calls to their own observation: its buckets differ in {differing} \
         value words"
    );
    let calls = callee
        .buckets
        .values()
        .map(|bucket| bucket.sequence)
        .chain(callee.noted.iter().copied())
        .collect::<BTreeSet<_>>();
    constants.retain(|&(address, _, call)| {
        let kept = !calls.contains(&call);
        if !kept {
            named.remove(&address);
        }
        kept
    });
    callee.noted.clear();
    callee.buckets.clear();
    callee.failure =
        Some(format!("its buckets differ in {differing} value words"));
    false
}

/// Observe one call of a selected candidate before its CPU body runs: trace
/// a call of a new bucket, and capture the host bytes of a bucket that holds
/// no complete capture yet; the capture completes when the call returns
/// ([`Execution::complete_pending`]). Answers whether a plan of the call's
/// bucket covers the call.
fn observe(
    context: &CallContext,
    arrival: Arrival,
    memory: *mut u8,
    capacity: usize,
) -> Result<bool, String> {
    let execution = &context.execution;
    let mut observed =
        execution.observed.lock().map_err(|_| "observation lock")?;
    observed.active = true;
    let sequence = observed.calls;
    observed.calls += 1;
    let Observed {
        callees,
        constants,
        named,
        pending,
        row_traces,
        inside,
        enclosed,
        deferred,
        ..
    } = &mut *observed;
    if defers(execution, context, callees, inside, enclosed, deferred) {
        return Ok(false);
    }
    let callee = callees.entry(context.callee).or_default();
    if callee.failure.is_some() {
        return Ok(false);
    }
    // A call whose values under one known variant equal a traced call's
    // follows that call's control flow, and so its variant.
    let known = callee
        .variants
        .iter()
        .enumerate()
        .filter_map(|(ordinal, variant)| {
            arrival
                .words(variant.protocol, &variant.paths, memory, capacity)
                .map(|words| {
                    (variant_key(ordinal, &words, &variant.values), words)
                })
        })
        .collect::<Vec<_>>();
    if known
        .iter()
        .any(|(key, _)| callee.retained.contains_key(key))
    {
        return Ok(false);
    }
    if let Some((bucket, words)) = known
        .iter()
        .filter_map(|(key, words)| {
            callee.buckets.get(key).map(|bucket| (bucket, words))
        })
        .find(|(bucket, _)| bucket.capture.complete)
    {
        note_constants(
            constants,
            named,
            &bucket.plan,
            words,
            memory.expose_provenance().to_u64(),
            sequence,
        );
        note_enclosed(
            execution,
            enclosed,
            &bucket.plan,
            words,
            memory.expose_provenance().to_u64(),
        );
        callee.noted.insert(sequence);
        // A later call of a captured bucket leaves the calls inside it to
        // their own observation: the stage serves the call where its guards
        // hold, and where they trap, the CPU body's calls take their own
        // stages.
        return Ok(false);
    }
    let (key, words) = match known
        .iter()
        .find(|(key, _)| callee.buckets.contains_key(key))
        .cloned()
    {
        Some(found) => found,
        None => {
            // The words of the call under every known variant differ from
            // each held bucket of that variant in CALL_DATA_WORDS or more
            // value words, or from a held bucket of its geometry in a value
            // word: the key carries call data, and the callee yields before
            // a trace of this call.
            if let Some(differing) = known
                .iter()
                .filter_map(|(key, _)| {
                    differing_values(callee, key).map(|words| {
                        if (words >= CALL_DATA_WORDS
                            && families(callee, key) >= CALL_DATA_FAMILIES)
                            || (words > 0 && repeated_geometry(callee, key))
                        {
                            words
                        } else {
                            0
                        }
                    })
                })
                .min()
                .filter(|&words| words > 0)
            {
                return Ok(yields(
                    callee,
                    context.callee,
                    differing,
                    constants,
                    named,
                ));
            }
            let started = std::time::Instant::now();
            let registers = arrival.registers();
            let array;
            let entry = match context.protocol {
                Protocol::Words => {
                    array = read_words(
                        memory,
                        capacity,
                        registers[0],
                        crate::compiler::trace::MAX_WORDS,
                    )?;
                    Entry {
                        protocol: Protocol::Words,
                        file: &array,
                        words_at: registers[0],
                        stack: 0,
                    }
                }
                Protocol::Registers => Entry {
                    protocol: Protocol::Registers,
                    file: registers,
                    words_at: 0,
                    stack: arrival.stack,
                },
            };
            let traced = execution.tracer().and_then(|tracer| unsafe {
                tracer.trace(context.callee, &entry, memory, capacity.to_u64())
            });
            let trace = match traced {
                Ok(trace) => trace,
                Err(reason) => {
                    ::wasm_direct_core::tracing::debug!(
                        "Polytime trace of callee {}: {reason}; this bucket \
                         keeps its CPU body",
                        context.callee
                    );
                    if known.is_empty() {
                        callee.failure = Some(reason.clone());
                        enclose_stop(
                            execution,
                            callees,
                            context.ordinal,
                            &reason,
                        );
                    } else {
                        for (key, _) in known {
                            callee.retained.insert(key, reason.clone());
                        }
                    }
                    return Ok(false);
                }
            };
            let variant = Variant::of(&trace);
            let ordinal = match callee
                .variants
                .iter()
                .position(|held| *held == variant)
            {
                Some(ordinal) => ordinal,
                None => {
                    if !callee.variants.is_empty() {
                        ::wasm_direct_core::tracing::info!(
                            "Polytime callee {} loads value words {:?} with \
                             address words {:?} over {} words beside {} \
                             variants: its buckets keep one plan per variant",
                            context.callee,
                            variant.values.iter().collect::<Vec<_>>(),
                            variant.addresses.iter().collect::<Vec<_>>(),
                            variant.paths.len(),
                            callee.variants.len()
                        );
                    }
                    callee.variants.push(variant.clone());
                    callee.variants.len() - 1
                }
            };
            let words = arrival
                .words(variant.protocol, &variant.paths, memory, capacity)
                .ok_or("the traced call's argument words leave guest memory")?;
            let key = variant_key(ordinal, &words, &variant.values);
            // A bucket that differs from every held bucket of its variant in
            // CALL_DATA_WORDS or more value words, or from a held bucket of
            // its geometry in a value word, carries call data in its key: a
            // class reads one runtime word, a position, so each call of the
            // callee would take a bucket of its own, and the calls inside it
            // take their own observation.
            if let Some(differing) =
                differing_values(callee, &key).filter(|&words| {
                    (words >= CALL_DATA_WORDS
                        && families(callee, &key) >= CALL_DATA_FAMILIES)
                        || (words > 0 && repeated_geometry(callee, &key))
                })
            {
                return Ok(yields(
                    callee,
                    context.callee,
                    differing,
                    constants,
                    named,
                ));
            }
            let files = file_backings(&words, &trace, memory, capacity);
            let bucket = ObservedBucket {
                words: words.clone(),
                trace,
                files,
            };
            let plan = match StagePlan::derive(
                context.callee,
                core::slice::from_ref(&bucket),
            )
            .and_then(|mut plans| {
                plans.pop().ok_or_else(|| String::from("bucket plan"))
            }) {
                Ok(plan) => plan,
                Err(reason) => {
                    ::wasm_direct_core::tracing::info!(
                        "Polytime bucket {key:?} of callee {}: {reason}",
                        context.callee
                    );
                    callee.retained.insert(key, reason);
                    return Ok(false);
                }
            };
            // A bucket whose traced plan compiles to no command schedule
            // keeps its CPU body, and the bound calls it makes stay open to
            // their own observation; a call of another shape (one row in
            // place of a prompt's rows) traces a bucket of its own. A second
            // bucket the same reason stops holds the callee's verdict: its
            // later calls keep their CPU body untraced.
            if let Err(reason) =
                rngd::replay::schedulable(&plan.stage, schedule_pes())
            {
                ::wasm_direct_core::tracing::warn!(
                    "Polytime bucket {key:?} of callee {} keeps its CPU body \
                     and leaves its bound calls to their own observation: no \
                     command schedule: {reason}",
                    context.callee
                );
                if callee.retained.values().any(|held| *held == reason) {
                    callee.failure = Some(reason.clone());
                }
                callee.retained.insert(key, reason);
                return Ok(false);
            }
            // A plan whose constants exceed one card's memory leaves the
            // call to its CPU body and the calls inside it to their own
            // observation; every bucket of the callee names the same
            // constants, so its later calls keep their CPU body untraced.
            let held = constant_ports(
                &plan,
                &words,
                memory.expose_provenance().to_u64(),
            )
            .iter()
            .map(|&(_, bytes)| bytes)
            .sum::<u64>();
            if held > device_bytes() {
                let reason = format!(
                    "its plan holds {held} bytes of constants, above the {} \
                     bytes of one card",
                    device_bytes()
                );
                ::wasm_direct_core::tracing::warn!(
                    "Polytime bucket {key:?} of callee {} keeps its CPU body \
                     and leaves its bound calls to their own observation: \
                     {reason}",
                    context.callee
                );
                callee.failure = Some(reason.clone());
                callee.retained.insert(key, reason);
                return Ok(false);
            }
            ::wasm_direct_core::tracing::info!(
                "Polytime traced callee {} bucket {key:?}: {} protocol, {} \
                 words, {} address words, {} value words, {} geometry words, {} address value words, {} inputs, {} \
                 outputs, {} fresh buffers, widths {:?}, {} steps ({} \
                 evaluated) in {:.2} s",
                context.callee,
                variant.protocol.name(),
                variant.paths.len(),
                bucket.trace.buffers.len(),
                bucket.trace.values().count(),
                variant.geometry.count(),
                variant.address_values.count(),
                plan.inputs.len(),
                plan.outputs.len(),
                bucket.trace.fresh.len(),
                bucket.trace.widths,
                bucket.trace.steps,
                bucket.trace.evaluated,
                started.elapsed().as_secs_f64()
            );
            if execution
                .closures
                .get(context.ordinal)
                .is_some_and(|closure| {
                    crate::compiler::source::computes_rows(
                        &execution.image,
                        closure,
                    )
                })
            {
                *row_traces += 1;
            }
            callee.buckets.insert(
                key.clone(),
                BucketObserved {
                    bucket,
                    plan,
                    capture: Capture::default(),
                    guest: memory.expose_provenance(),
                    sequence,
                    within: profile::enclosing(execution)
                        .into_iter()
                        .filter_map(|ordinal| {
                            execution.profile.records.get(ordinal).copied()
                        })
                        .collect(),
                },
            );
            (key, words)
        }
    };
    callee.noted.insert(sequence);
    let bucket = callee.buckets.get_mut(&key).ok_or("observed bucket")?;
    note_constants(
        constants,
        named,
        &bucket.plan,
        &words,
        memory.expose_provenance().to_u64(),
        sequence,
    );
    note_enclosed(
        execution,
        enclosed,
        &bucket.plan,
        &words,
        memory.expose_provenance().to_u64(),
    );
    let mut before = Vec::with_capacity(bucket.plan.inputs.len());
    for port in &bucket.plan.inputs {
        before.push(match port.kind {
            PortKind::Constant => None,
            _ => {
                let address = port_address(&words, port);
                Some(captured(
                    memory.expose_provenance().to_u64() + address.to_unsigned(),
                    guest_slice(memory, capacity, address, port.bytes)?,
                ))
            }
        });
    }
    let mut ranges = Vec::new();
    for (output, ports) in
        [(false, &bucket.plan.inputs), (true, &bucket.plan.outputs)]
    {
        for (index, port) in
            ports.iter().enumerate().filter(|(_, port)| port.observable)
        {
            ranges.push((
                output,
                index,
                port_address(&words, port).to_unsigned(),
                port.bytes,
            ));
        }
    }
    let pointer = if execution.image.pointer_width()
        == polyasm_format::syscall::PointerWidth::Bits32
    {
        4
    } else {
        8
    };
    let word_count = bucket.plan.word_count;
    let fresh = bucket
        .plan
        .fresh
        .iter()
        .enumerate()
        .filter_map(|(ordinal, fresh)| {
            let at = match (fresh.word.to_usize()).checked_sub(word_count) {
                Some(container) => {
                    FreshAt::Inside(container, fresh.offset.to_u64())
                }
                None => FreshAt::Guest(
                    words
                        .get(fresh.word.to_usize())?
                        .wrapping_add(fresh.offset.to_u64()),
                ),
            };
            let bytes = bucket.bucket.trace.fresh.get(fresh.allocation)?.bytes;
            Some((bucket.plan.outputs.len() + ordinal, at, bytes, pointer))
        })
        .collect();
    bucket.capture = Capture {
        before,
        after: Vec::new(),
        complete: false,
    };
    bucket.guest = memory.expose_provenance();
    *pending = Some(Pending {
        callee: context.callee,
        key,
        ranges,
        fresh,
        ordinal: context.ordinal,
        stack: arrival.stack,
        memory: memory.expose_provenance(),
        capacity,
    });
    Ok(true)
}

/// The bytes of device memory one card holds, as the device class the
/// runtime drives publishes them.
fn device_bytes() -> u64 {
    static BYTES: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *BYTES.get_or_init(|| {
        crate::runtime::backend::classes()
            .iter()
            .map(|class| class.device_bytes)
            .max()
            .unwrap_or(u64::MAX)
    })
}

/// The file-backed constants of one call of `plan`: host address and bytes
/// of each constant port its words name.
fn constant_ports(
    plan: &StagePlan,
    words: &[u64],
    memory: u64,
) -> Vec<(u64, u64)> {
    plan.inputs
        .iter()
        .filter(|port| port.kind == PortKind::Constant)
        .filter(|port| {
            port.words
                .iter()
                .all(|&(word, _)| word.to_usize() < words.len())
        })
        .map(|port| {
            (
                memory.wrapping_add(port_address(words, port).to_unsigned()),
                port.bytes,
            )
        })
        .collect()
}

/// Whether the observation leaves the call of `context` to its CPU body
/// and the calls inside it to their own observation, before any trace of
/// its callee: the first call of a candidate that encloses a selected
/// candidate computing operator rows, every call while a candidate its
/// calls entered holds no traced bucket and no verdict, and every call once
/// the constants the calls inside it named exceed one card's memory, where
/// the callee keeps its CPU body.
fn defers(
    execution: &Arc<Execution>,
    context: &CallContext,
    callees: &mut BTreeMap<u32, CalleeObserved>,
    inside: &BTreeMap<usize, BTreeSet<usize>>,
    enclosed: &BTreeMap<usize, (BTreeMap<u64, u64>, u64)>,
    deferred: &mut BTreeSet<usize>,
) -> bool {
    let open = |callee: Option<&CalleeObserved>| {
        callee.is_none_or(|callee| {
            callee.failure.is_none()
                && callee.variants.is_empty()
                && callee.retained.is_empty()
        })
    };
    if !open(callees.get(&context.callee)) {
        return false;
    }
    let ordinal = context.ordinal;
    let records = &execution.profile.records;
    let first = deferred.insert(ordinal);
    if first
        && (0..records.len()).any(|inner| {
            execution.profile.selected(inner)
                && execution.traces(inner)
                && encloses(execution, ordinal, inner)
        })
    {
        ::wasm_direct_core::tracing::info!(
            "Polytime callee {} leaves its first call to the calls inside it",
            context.callee
        );
        return true;
    }
    if inside
        .get(&ordinal)
        .into_iter()
        .flatten()
        .filter(|&&inner| inner != ordinal)
        .any(|&inner| {
            records
                .get(inner)
                .is_some_and(|record| open(callees.get(record)))
        })
    {
        return true;
    }
    let bytes = enclosed.get(&ordinal).map_or(0, |(_, bytes)| *bytes);
    if bytes > device_bytes() {
        let reason = format!(
            "the calls inside it name {bytes} bytes of constants, above the \
             {} bytes of one card",
            device_bytes()
        );
        ::wasm_direct_core::tracing::warn!(
            "Polytime callee {} keeps its CPU body and leaves its bound calls \
             to their own observation: {reason}",
            context.callee
        );
        callees.entry(context.callee).or_default().failure = Some(reason);
        return true;
    }
    false
}

/// Record the constants one observed call names in every open call around
/// it, once per enclosing candidate.
fn note_enclosed(
    execution: &Arc<Execution>,
    enclosed: &mut BTreeMap<usize, (BTreeMap<u64, u64>, u64)>,
    plan: &StagePlan,
    words: &[u64],
    memory: u64,
) {
    let ports = constant_ports(plan, words, memory);
    for outer in profile::enclosing(execution) {
        let (held, bytes) = enclosed.entry(outer).or_default();
        for &(address, size) in &ports {
            for (start, end) in
                uncovered(held, address, address.saturating_add(size))
            {
                held.insert(start, end);
                *bytes = bytes.saturating_add(end - start);
            }
        }
    }
}

/// The parts of `[start, end)` that the disjoint ranges of `held` (start to
/// end) leave uncovered, in address order.
fn uncovered(
    held: &BTreeMap<u64, u64>,
    start: u64,
    end: u64,
) -> Vec<(u64, u64)> {
    let mut pieces = Vec::new();
    let mut at = held
        .range(..start)
        .next_back()
        .map_or(start, |(_, &stop)| stop.max(start));
    for (&begin, &stop) in held.range(start..end) {
        if begin > at {
            pieces.push((at, begin));
        }
        at = at.max(stop);
    }
    if at < end {
        pieces.push((at, end));
    }
    pieces
}

/// Record the file-backed constant bytes one warm-up call names that no
/// earlier call named: each host range no named range covers yet.
fn note_constants(
    constants: &mut Vec<(u64, u64, u64)>,
    named: &mut BTreeMap<u64, u64>,
    plan: &StagePlan,
    words: &[u64],
    memory: u64,
    sequence: u64,
) {
    for (address, bytes) in constant_ports(plan, words, memory) {
        for (start, end) in
            uncovered(named, address, address.saturating_add(bytes))
        {
            named.insert(start, end);
            constants.push((start, end - start, sequence));
        }
    }
}

/// File tensors or regions holding the bytes of each read-only address word
/// whose guest bytes still equal the file's: a read buffer the guest freed
/// and allocated again holds other bytes.
fn file_backings(
    words: &[u64],
    trace: &crate::compiler::trace::CallTrace,
    memory: *mut u8,
    capacity: usize,
) -> BTreeMap<u32, FileBacking> {
    static TENSORS: Mutex<
        BTreeMap<crate::compiler::trace::Origin, Option<Vec<FileTensor>>>,
    > = Mutex::new(BTreeMap::new());
    let Ok(regions) = FILE_READS
        .lock()
        .map(|reads| reads.regions.values().cloned().collect::<Vec<_>>())
    else {
        return BTreeMap::new();
    };
    let Ok(mut tensors) = TENSORS.lock() else {
        return BTreeMap::new();
    };
    let store = crate::compiler::store::FsStore::attached();
    for region in &regions {
        let file = region.origin.at(0);
        tensors.entry(file.clone()).or_insert_with(|| match &store {
            Some(store) => crate::compiler::trace::file_tensors(&file, store),
            None => crate::compiler::trace::file_tensors(
                &file,
                &crate::compiler::store::HostFiles,
            ),
        });
    }
    let read = |origin: &crate::compiler::trace::Origin, length: u64| {
        use crate::compiler::store::Store;
        match &store {
            Some(store) => store.read_origin(origin, length),
            None => {
                crate::compiler::store::HostFiles.read_origin(origin, length)
            }
        }
    };
    trace
        .buffers
        .iter()
        .filter(|(_, buffer)| buffer.written.is_none())
        .filter_map(|(&word, buffer)| {
            let address = words[word.to_usize()];
            let start = (address.to_signed() + buffer.lo).to_unsigned();
            let end = (address.to_signed() + buffer.hi).to_unsigned();
            if !file_bytes_held(&regions, memory, capacity, start, end, &read) {
                return None;
            }
            crate::compiler::trace::file_backing(
                &regions, &tensors, address, buffer.lo, buffer.hi,
            )
            .map(|backing| (word, backing))
        })
        .collect()
}

/// Reads the bytes of one file origin from one offset.
type OriginRead<'a> = dyn Fn(&crate::compiler::trace::Origin, u64) -> Result<Vec<u8>, String>
    + 'a;

/// Whether guest range `[start, end)` holds the bytes the file reads placed
/// there: 64-byte probes at its start, middle and end equal the file's.
fn file_bytes_held(
    regions: &[FileRegion],
    memory: *mut u8,
    capacity: usize,
    start: u64,
    end: u64,
    read: &OriginRead<'_>,
) -> bool {
    if end <= start || end > capacity.to_u64() {
        return false;
    }
    let width = FILE_PROBE_BYTES.min(end - start);
    let middle = start + ((end - start) / 2).saturating_sub(width / 2);
    [start, middle, end - width].iter().all(|&at| {
        let Some(region) = regions.iter().find(|region| {
            region.guest <= at && at + width <= region.guest + region.bytes
        }) else {
            return false;
        };
        // SAFETY: `[at, at + width)` lies inside the guest memory of `capacity`
        // bytes.
        let held = unsafe {
            core::slice::from_raw_parts(
                memory.add(at.to_usize_or_max()),
                width.to_usize_or_max(),
            )
        };
        read(
            &region
                .origin
                .at(region.origin.offset() + (at - region.guest)),
            width,
        )
        .is_ok_and(|bytes| bytes == held)
    })
}

/// Compile, load, admit and serve the observed buckets; the outcome lands
/// beside the image's plans.
fn deploy(execution: &Arc<Execution>) {
    let started = std::time::Instant::now();
    let (served, reason) = match deployment(execution) {
        Ok(()) => {
            let served = execution
                .deployed
                .get()
                .and_then(|deployed| {
                    deployed.plans.read().ok().map(|plans| plans.len())
                })
                .unwrap_or(0);
            ::wasm_direct_core::tracing::info!(
                "Polytime NPU deployment serves {served} buckets after {:.1} s",
                started.elapsed().as_secs_f64()
            );
            if served == 0 {
                execution.withdraw();
            }
            // Served-work counters start where admission left the device.
            if let (Some(deployed), Ok(mut report)) =
                (execution.deployed.get(), execution.served_report.lock())
            {
                let moved = deployed
                    .resident
                    .lock()
                    .map(|resident| resident.moved())
                    .unwrap_or_default();
                *report = [
                    0,
                    execution.served.load(Ordering::Acquire),
                    execution.declined.load(Ordering::Acquire),
                    moved.0,
                    moved.1,
                ];
            }
            execution.enter(if served == 0 { CPU_ONLY } else { SERVING });
            (served, String::new())
        }
        Err(reason) => {
            ::wasm_direct_core::tracing::info!(
                "Polytime NPU deployment: {reason}; candidate calls keep their \
                 CPU bodies"
            );
            execution.withdraw();
            execution.enter(CPU_ONLY);
            (0, reason)
        }
    };
    let reason = reason.chars().take(OUTCOME_REASON).collect::<String>();
    cache::store_outcome(
        &execution.bytes,
        &polytime_core::json::json!({
            "executable": cache::executable(),
            "served": served,
            "reason": reason,
            "seconds": started.elapsed().as_secs_f64(),
        }),
    );
}

/// Plan, compile and deploy the observed stages; a build without the npu
/// feature or off Linux deploys nowhere.
fn deployment(execution: &Arc<Execution>) -> Result<(), String> {
    cfg_select! {
        all(feature = "linux", target_os = "linux") => npu_deployment(execution),
        _ => {
            let _ = execution;
            Err("resident NPU deployment requires Linux and the npu build \
                 feature"
                .into())
        }
    }
}

/// Fused PEs the schedule check compiles for: the cluster a stage lease
/// gives, the device's own hardware cluster.
fn schedule_pes() -> u8 {
    u8::try_from(crate::arch::furiosa::rngd::CLUSTER_PES).unwrap_or(u8::MAX)
}

/// The guest memory the warm-up observed left: the deployment stops.
fn staying(execution: &Execution) -> Result<(), String> {
    if execution.leaving.load(Ordering::Acquire) {
        return Err("the guest memory the warm-up observed left".into());
    }
    Ok(())
}

fn npu_deployment(execution: &Arc<Execution>) -> Result<(), String> {
    let snapshot = classes::snapshot(execution)?;
    // A callee whose class stages hold rows outside the unit programs keeps
    // its traced calls as exact buckets: the plans derive again with that
    // callee held exact.
    let mut held = BTreeSet::new();
    let (mut stages, mut plans, shapes, runtime, mut unscheduled) = loop {
        let classes::Derived {
            mut stages,
            mut plans,
            shapes,
            runtime,
            ..
        } = classes::derive(execution, &snapshot, &held)?;
        // A plan that writes no port leaves the guest nothing a device call
        // hands back: its calls keep their CPU bodies.
        let writes = |plan: &StagePlan| {
            !plan.outputs.is_empty()
                || plan
                    .inputs
                    .iter()
                    .any(|port| port.kind == PortKind::Mutable)
        };
        let kept = plans
            .iter()
            .map(|(_, plan)| writes(plan))
            .collect::<Vec<_>>();
        let mut index = 0;
        stages.retain(|_| {
            index += 1;
            kept[index - 1]
        });
        plans.retain(|(_, plan)| writes(plan));
        if kept.iter().any(|kept| !kept) {
            ::wasm_direct_core::tracing::info!(
                "Polytime NPU deployment: {} stage plans write no port and \
                 keep their CPU bodies",
                kept.iter().filter(|kept| !**kept).count()
            );
        }
        if stages.is_empty() {
            return Err("warm-up traced no bucket that writes a port".into());
        }
        staying(execution)?;
        // A stage serves as one static command schedule on the units: a
        // plan whose rows some unit program leaves keeps its callee's CPU
        // body, and so does every stage of the same variant.
        let mut unscheduled = BTreeMap::new();
        for (ordinal, stage) in stages.iter().enumerate() {
            let plan = &plans[ordinal].1;
            // A capacity class must fit the device before its rows expand
            // into a static command stream. Wider classes keep the captured
            // exact buckets through the existing classed/held path below.
            let bytes = plan
                .inputs
                .iter()
                .chain(&plan.outputs)
                .map(|port| port.capacity)
                .chain(plan.fresh.iter().map(|port| port.capacity))
                .fold(0_u64, u64::saturating_add);
            if bytes > device_bytes() {
                unscheduled.insert(
                    ordinal,
                    format!(
                        "its ports hold {bytes} bytes, above the {} bytes of one card",
                        device_bytes()
                    ),
                );
            } else if let Err(reason) =
                rngd::replay::schedulable(stage, schedule_pes())
            {
                unscheduled.insert(ordinal, reason);
            }
        }
        let mut classed = BTreeMap::new();
        for (&ordinal, reason) in &unscheduled {
            let plan = &plans[ordinal].1;
            if plan.runtime.is_some() && !held.contains(&plan.callee) {
                classed.entry(plan.callee).or_insert_with(|| reason.clone());
            }
        }
        if classed.is_empty() {
            break (stages, plans, shapes, runtime, unscheduled);
        }
        for (callee, reason) in &classed {
            ::wasm_direct_core::tracing::info!(
                "Polytime callee {callee} keeps its traced calls as exact \
                 buckets: its class stages hold rows outside the unit \
                 programs: {}",
                reason.chars().take(OUTCOME_REASON).collect::<String>()
            );
        }
        held.extend(classed.into_keys());
    };
    let variants = unscheduled
        .iter()
        .map(|(&ordinal, reason)| {
            ((plans[ordinal].1.callee, plans[ordinal].0), reason.clone())
        })
        .collect::<Vec<_>>();
    for (ordinal, (variant, plan)) in plans.iter().enumerate() {
        if let Some((_, reason)) = variants
            .iter()
            .find(|(shared, _)| *shared == (plan.callee, *variant))
        {
            unscheduled.entry(ordinal).or_insert_with(|| reason.clone());
        }
    }
    for (&ordinal, reason) in unscheduled.iter().rev() {
        ::wasm_direct_core::tracing::warn!(
            "Polytime stage plan {ordinal} of callee {} variant {} keeps its \
             CPU body: no command schedule: {}",
            plans[ordinal].1.callee,
            plans[ordinal].0,
            reason.chars().take(OUTCOME_REASON).collect::<String>()
        );
        stages.remove(ordinal);
        plans.remove(ordinal);
    }
    if stages.is_empty() {
        return Err("no stage plan compiles to a command schedule".into());
    }
    let compiled = std::time::Instant::now();
    let placement = crate::compiler::trace::gateway_placement(settings().pes);
    let prepared = loop {
        let prepared =
            cache::prepare_stages(&execution.bytes, &stages, &placement)?;
        if prepared.stages.len() == plans.len() {
            break prepared;
        }
        // A stage whose lowering or source admission stops keeps its
        // callee's CPU body, and so does every stage of the same variant:
        // they share its argument words and how the callee uses them. The
        // remaining stages compile again.
        let mut failed = failed_stages(&prepared, &stages);
        if failed.is_empty() {
            return Err(format!(
                "{} stage plans compiled into {} device stages: {:?}",
                plans.len(),
                prepared.stages.len(),
                prepared
                    .roots
                    .iter()
                    .map(|root| &root.placement)
                    .collect::<Vec<_>>()
            ));
        }
        let variants = failed
            .iter()
            .map(|(&ordinal, reason)| {
                ((plans[ordinal].1.callee, plans[ordinal].0), reason.clone())
            })
            .collect::<Vec<_>>();
        for (ordinal, (variant, plan)) in plans.iter().enumerate() {
            if let Some((_, reason)) = variants
                .iter()
                .find(|(shared, _)| *shared == (plan.callee, *variant))
            {
                failed.entry(ordinal).or_insert_with(|| reason.clone());
            }
        }
        for (&ordinal, reason) in failed.iter().rev() {
            ::wasm_direct_core::tracing::warn!(
                "Polytime stage plan {ordinal} of callee {} variant {} keeps \
                 its CPU body: {}",
                plans[ordinal].1.callee,
                plans[ordinal].0,
                reason.chars().take(OUTCOME_REASON).collect::<String>()
            );
            stages.remove(ordinal);
            plans.remove(ordinal);
        }
        if stages.is_empty() {
            return Err("every stage plan stops its lowering".into());
        }
    };
    ::wasm_direct_core::tracing::info!(
        "Polytime NPU deployment compiled {} device stages for {} callees in \
         {:.1} s",
        prepared.stages.len(),
        shapes.len(),
        compiled.elapsed().as_secs_f64()
    );
    staying(execution)?;
    execution.enter(DEPLOYING);
    let loaded = std::time::Instant::now();
    let constants = execution
        .observed
        .lock()
        .map(|observed| observed.constants.clone())
        .unwrap_or_default();
    let resident = deploy::deploy(&prepared, &constants)?;
    ::wasm_direct_core::tracing::info!(
        "Polytime NPU deployment loaded the device stages on its own driver in \
         {:.1} s",
        loaded.elapsed().as_secs_f64()
    );
    let table = plans
        .iter()
        .enumerate()
        .map(|(ordinal, (variant, plan))| {
            (
                (plan.callee, classes::entry_key(*variant, plan)),
                (ordinal, plan.clone()),
            )
        })
        .collect();
    let served = shapes.keys().copied().collect::<BTreeSet<u32>>();
    execution.hold(&served);
    let guarded = plans
        .iter()
        .enumerate()
        .filter(|(_, (_, plan))| answers_cpu(plan))
        .map(|(ordinal, _)| ordinal)
        .collect();
    let deployed = Deployed {
        prepared,
        plans: RwLock::new(table),
        shapes,
        runtime,
        resident: Mutex::new(resident),
        served: RwLock::new(served),
        standby: RwLock::new(BTreeMap::new()),
        guarded,
    };
    execution.hold_devices();
    if execution.deployed.set(deployed).is_err() {
        return Err("the deployment was already published".into());
    }
    staying(execution)?;
    execution.enter(ADMITTING);
    let captures = snapshot
        .into_iter()
        .flat_map(|callee| {
            let owner = callee.callee;
            callee
                .observations
                .into_iter()
                .map(move |observation| (owner, observation))
        })
        .collect::<Vec<_>>();
    admission::admit(execution, captures)
}

/// Stage ordinals one compilation stopped, with the reason: a lowering
/// stop names its stage (`stage-<ordinal>`), and a root
/// whose source admission stops takes every stage entered at its record.
fn failed_stages(
    prepared: &PreparedOffloads,
    stages: &[polytime_core::json::Value],
) -> BTreeMap<usize, String> {
    use crate::compiler::compile::{OffloadPlacement, OffloadReason};
    let mut failed = BTreeMap::new();
    for root in &prepared.roots {
        let OffloadPlacement::Deferred { reasons } = &root.placement else {
            continue;
        };
        for reason in reasons {
            // A lowering stop that names its stage takes that stage alone,
            // one that names a device callable takes each stage entered at
            // that record, and every other stop takes each stage entered at
            // its root.
            let named = match reason {
                OffloadReason::Lowering(text)
                | OffloadReason::StageBinding(text) => text
                    .split("stage-")
                    .skip(1)
                    .filter_map(|tail| {
                        tail.get(..5)
                            .and_then(|digits| digits.parse::<usize>().ok())
                    })
                    .find(|&ordinal| ordinal < stages.len()),
                _ => None,
            };
            let text = match reason {
                OffloadReason::Lowering(text)
                | OffloadReason::StageBinding(text) => text.clone(),
                other => format!("{other:?}"),
            };
            if let Some(ordinal) = named {
                failed.entry(ordinal).or_insert(text);
                continue;
            }
            let entered_at = |record: u64| {
                stages
                    .iter()
                    .enumerate()
                    .filter(|(_, stage)| {
                        stage
                            .pointer("/entry/record")
                            .and_then(polytime_core::json::Value::as_u64)
                            == Some(record)
                    })
                    .map(|(ordinal, _)| ordinal)
                    .collect::<Vec<_>>()
            };
            // A device callable inside the closure, entered by no stage,
            // takes the stages of the root.
            let callable = text
                .split(DEVICE_CALLABLE)
                .nth(1)
                .and_then(|tail| tail.split(' ').next())
                .and_then(|digits| digits.parse::<u64>().ok())
                .map(entered_at)
                .filter(|ordinals| !ordinals.is_empty());
            let ordinals = callable
                .unwrap_or_else(|| entered_at(u64::from(root.root_record)));
            for ordinal in ordinals {
                failed.entry(ordinal).or_insert_with(|| text.clone());
            }
        }
    }
    failed
}

/// Port of one served call: the plan's port at this call's guest address.
struct CallPort {
    address: u64,
    /// The tensor the runtime keeps for this port: its host address, or for
    /// a file-backed constant the host address of the live bytes it copies.
    identity: u64,
    bytes: usize,
    capacity: usize,
    residency: InputResidency,
    device_writable: bool,
    written: Option<(u64, u64)>,
}

/// How one guest call ended: on the device, or declined to its source body
/// before any device work, with the reason.
pub(crate) enum Outcome {
    Executed,
    Declined(String),
    /// The device answered with the CPU body: a guard of the stage met an
    /// integer outside its range.
    Answered(String),
}

/// The identities a failed device call leaves stale on the device: every
/// input the device writes and every output.
fn stale(inputs: &[InputTensor<'_>], outputs: &[OutputTensor<'_>]) -> Vec<u64> {
    inputs
        .iter()
        .filter(|input| input.residency != InputResidency::ReadOnly)
        .map(|input| input.identity)
        .chain(outputs.iter().map(|output| output.identity))
        .collect()
}

/// Hands a device call to its CPU body when the PE answers with the CPU: a
/// row guard outside its range answers [`rngd::rows::TRAPPED`], which the
/// resident runtime reports as the OS error of that status beside its PE
/// report. The device bytes the call's ports cover come back to the host and
/// the `stale` identities leave the device, so the CPU body reads and writes
/// host bytes alone. Every other error stands.
fn hand_back(
    execution: &Execution,
    dirty: &mut Vec<DirtyOutput>,
    resident: &mut dyn ResidentExecution,
    (inputs, outputs): (&[CallPort], &[CallPort]),
    stale: &[u64],
    error: String,
) -> Result<Outcome, String> {
    let answered = i32::try_from(rngd::rows::TRAPPED).is_ok_and(|status| {
        error.contains(&format!(
            "{}; PE",
            std::io::Error::from_raw_os_error(status)
        ))
    });
    if !answered {
        return Err(error);
    }
    for port in inputs.iter().chain(outputs) {
        execution.materialize(dirty, resident, port.address, port.bytes)?;
    }
    for &identity in stale {
        resident.invalidate(identity);
    }
    Ok(Outcome::Answered(format!(
        "the device answers with the CPU body: {error}"
    )))
}

/// One more call of `callee` in a row answered with the CPU body: at
/// [`ANSWERED_CALLS`], the callee's calls run their CPU bodies at once and
/// the calls inside them take their own stages, the standby ones among
/// them.
fn answered(execution: &Execution, callee: u32) {
    let Ok(mut answered) = execution.answered.lock() else {
        return;
    };
    let count = answered.entry(callee).or_default();
    *count += 1;
    if *count < ANSWERED_CALLS {
        return;
    }
    answered.remove(&callee);
    if let Some(deployed) = execution.deployed.get()
        && let Ok(mut served) = deployed.served.write()
        && served.remove(&callee)
    {
        // The calls inside it take their standby stages.
        if let Ok(mut standby) = deployed.standby.write()
            && let Some(inner) = standby.remove(&callee)
        {
            served.extend(inner);
        }
        execution.hold(&served);
        ::wasm_direct_core::tracing::warn!(
            "Polytime callee {callee} runs its CPU body from here: its stage \
             answered {ANSWERED_CALLS} calls in a row with the CPU body"
        );
    }
}

/// Whether the stage of `plan` answers some calls with their CPU body: its
/// replay guards a row-written integer or bounds the passes of a loop.
fn answers_cpu(plan: &StagePlan) -> bool {
    plan.stage
        .get("replay")
        .and_then(polytime_core::json::Value::as_array)
        .is_some_and(|events| {
            events.iter().any(|event| {
                event.get("guard").is_some() || event.get("again").is_some()
            })
        })
}

unsafe fn execute(
    context: &CallContext,
    arrival: Arrival,
    memory: *mut u8,
    capacity: usize,
) -> Result<Outcome, String> {
    unsafe {
        execute_with(context, arrival, memory, capacity, None, None, None)
    }
}

/// Where the fresh ports of one call take their guest bytes: `(bytes,
/// align)` to the guest address of an allocation.
pub(crate) type Allocate<'a> =
    &'a mut dyn FnMut(u64, u64) -> Result<u64, String>;

/// [`execute`] with the bytes and written range of every port given, inputs
/// then outputs, in place of the plan's, and with the runtime identity of
/// each file-backed constant input given where it names one.
/// A call's fresh ports take their guest allocations from `allocate`, the
/// image's own allocator over live guest memory without it.
/// One port extent a call is given: its bytes and the range it writes.
type Extent = (u64, Option<(u64, u64)>);

/// The port extents a call is given, inputs then outputs.
pub(super) type Extents = [Extent];

unsafe fn execute_with(
    context: &CallContext,
    arrival: Arrival,
    memory: *mut u8,
    capacity: usize,
    given: Option<&Extents>,
    constants: Option<&[Option<u64>]>,
    allocate: Option<Allocate<'_>>,
) -> Result<Outcome, String> {
    let execution = &context.execution;
    let _busy = Busy::enter();
    // `--polytime-resident-timing`: a call of a millisecond or more prints
    // the microseconds of its parts.
    let phases = crate::offload::settings()
        .resident_timing
        .then(|| (std::time::Instant::now(), Vec::new()));
    let mut phases = phases;
    let mut mark = |name: &'static str| {
        if let Some((started, marks)) = phases.as_mut() {
            marks.push((name, started.elapsed().as_micros()));
        }
    };
    let Some(deployed) = execution.deployed.get() else {
        return Ok(Outcome::Declined(
            "the deployment serves no bucket yet".into(),
        ));
    };
    if !deployed.shapes.contains_key(&context.callee) {
        return Ok(Outcome::Declined("the callee has no served bucket".into()));
    }
    // A register-protocol stage holds ports alone: a callee that answers in
    // registers keeps its CPU body.
    let answers = context.protocol == Protocol::Registers
        && execution
            .image
            .program()
            .function_by_record(context.callee)
            .is_some_and(|function| !function.returns.is_empty());
    if answers {
        return Ok(Outcome::Declined("the callee answers in registers".into()));
    }
    if execution.lazy {
        execution.establish_guest_memory(memory, capacity)?;
    }
    mark("established");
    let mut failure = None;
    let selected =
        deployed.select(context.callee, &mut |_, variant| match execution
            .live_words(deployed, variant, arrival, memory, capacity)
        {
            Ok(words) => words,
            Err(error) => {
                failure = Some(error);
                None
            }
        })?;
    if let Some(error) = failure {
        return Err(error);
    }
    mark("selected");
    let Some(classes::Selected {
        stage: ordinal,
        plan,
        words,
        ..
    }) = selected
    else {
        return Ok(Outcome::Declined(
            "source arguments match no compiled stage bucket".into(),
        ));
    };
    let extents = match given {
        Some(given) => given.to_vec(),
        None => match plan.extents(&words) {
            Some(extents) => extents,
            None => {
                return Ok(Outcome::Declined(
                    "the runtime word leaves an exact extent of its class"
                        .into(),
                ));
            }
        },
    };
    if extents.len() != plan.inputs.len() + plan.outputs.len() {
        return Err("call extents name another port count".into());
    }
    // Address words of one port keep the offsets the bucket compiled.
    for (index, port) in plan.inputs.iter().chain(&plan.outputs).enumerate() {
        let lead = words[port.words[0].0.to_usize()].to_signed()
            - port.words[0].1.to_signed();
        if port.words.iter().any(|&(word, offset)| {
            words[word.to_usize()].to_signed() - offset.to_signed() != lead
        }) {
            return Ok(Outcome::Declined(format!(
                "address words alias differently than the bucket: port {index} \
                of {} bytes, (word, bucket offset, live offset) {:?}",
                port.bytes,
                port.words
                    .iter()
                    .map(|&(word, offset)| (
                        word,
                        offset,
                        words[word.to_usize()].to_signed() - lead
                    ))
                    .collect::<Vec<_>>()
            )));
        }
    }
    let place = |(port, &(port_bytes, written)): (
        &crate::compiler::trace::PortPlan,
        &Extent,
    )|
     -> Result<CallPort, String> {
        let address = port_address(&words, port);
        if port_bytes > port.capacity {
            return Err("call extent exceeds its port capacity".into());
        }
        let bytes = usize::try_from(port_bytes)
            .map_err(|_| "port bytes exceed host width")?;
        guest_slice(memory, capacity, address, port_bytes)?;
        let (residency, device_writable) = match port.kind {
            PortKind::Constant => (InputResidency::ReadOnly, false),
            PortKind::Input => (InputResidency::HostUpdated, false),
            PortKind::Mutable => (InputResidency::Mutable, true),
            PortKind::Output => (InputResidency::HostUpdated, false),
        };
        Ok(CallPort {
            address: memory.expose_provenance().to_u64()
                + address.to_unsigned(),
            identity: memory.expose_provenance().to_u64()
                + address.to_unsigned(),
            bytes,
            capacity: usize::try_from(port.capacity)
                .map_err(|_| "port capacity exceeds host width")?,
            residency,
            device_writable,
            written,
        })
    };
    mark("checked");
    let mut inputs = plan
        .inputs
        .iter()
        .zip(&extents)
        .map(place)
        .collect::<Result<Vec<_>, _>>()?;
    for (port, identity) in inputs.iter_mut().zip(constants.unwrap_or_default())
    {
        if let (
            InputResidency::ReadOnly | InputResidency::HostUpdated,
            Some(identity),
        ) = (port.residency, identity)
        {
            port.identity = *identity;
            // A replay reads a live constant at its live guest bytes, and
            // the replica leaves its region untouched.
            if port.residency == InputResidency::ReadOnly {
                port.address = *identity;
            }
        }
    }
    let mut outputs = plan
        .outputs
        .iter()
        .zip(&extents[plan.inputs.len()..])
        .map(place)
        .collect::<Result<Vec<_>, _>>()?;
    // Allocations the caller receives: one guest allocation each, written
    // by the device as an output port after the guest's; the call leaves its
    // address where the CPU body leaves it.
    let pointer = if execution.image.pointer_width()
        == polyasm_format::syscall::PointerWidth::Bits32
    {
        4
    } else {
        8
    };
    let mut held = Vec::with_capacity(plan.fresh.len());
    let mut live = |bytes: u64, align: u64| {
        execution.tracer().and_then(|tracer| unsafe {
            tracer.allocate(
                bytes,
                align,
                arrival.stack,
                memory,
                capacity.to_u64(),
            )
        })
    };
    // Served calls take the guest's own allocator; a replay's region holds
    // the traced bytes alone.
    let own_pages = allocate.is_none() && crate::offload::settings().own_pages;
    let allocate: Allocate<'_> = match allocate {
        Some(allocate) => allocate,
        None => &mut live,
    };
    // Every fresh port takes its guest allocation first: a port inside
    // another names that port's word past the call's words.
    let mut guests = Vec::with_capacity(plan.fresh.len());
    for fresh in &plan.fresh {
        // A wide fresh port takes whole pages of its own: the guest's other
        // bytes stay off the pages that hold its device record, so guest
        // accesses beside it meet open pages.
        // Its alignment to its size's power of two keeps it inside one 2 MiB
        // host page, which a device-to-host span reaches whole.
        let (bytes, align) = if own_pages && fresh.capacity >= OWN_PAGES_BYTES {
            (
                fresh.capacity.next_multiple_of(PAGE),
                fresh.align.max(PAGE).max(
                    fresh.capacity.next_power_of_two().min(OWN_PAGES_ALIGN),
                ),
            )
        } else {
            (fresh.capacity, fresh.align)
        };
        let guest = match allocate(bytes, align) {
            Ok(guest) => guest,
            Err(reason) => {
                return Ok(Outcome::Declined(format!(
                    "fresh port allocation: {reason}"
                )));
            }
        };
        let bytes = usize::try_from(fresh.capacity)
            .map_err(|_| "fresh port bytes exceed host width")?;
        guest_slice(memory, capacity, guest.to_signed(), fresh.capacity)?;
        outputs.push(CallPort {
            address: memory.expose_provenance().to_u64() + guest,
            identity: memory.expose_provenance().to_u64() + guest,
            bytes,
            capacity: bytes,
            residency: InputResidency::HostUpdated,
            device_writable: false,
            written: None,
        });
        guests.push(guest);
    }
    for (fresh, &guest) in plan.fresh.iter().zip(&guests) {
        let base = match (fresh.word.to_usize()).checked_sub(plan.word_count) {
            Some(container) => guests.get(container).copied(),
            None => words.get(fresh.word.to_usize()).copied(),
        };
        let Some(base) = base else {
            return Ok(Outcome::Declined(
                "a fresh port's word lies past the call's words".into(),
            ));
        };
        held.push((
            memory.expose_provenance().to_u64()
                + base.wrapping_add(fresh.offset.to_u64()),
            guest,
        ));
    }
    // References to caller-owned buffers keep the caller's addresses when
    // the device returns them. Fresh allocations above and borrowed
    // references here share the same pointer-sized copy-back path.
    for field in plan
        .stage
        .get("borrowed")
        .and_then(polytime_core::json::Value::as_array)
        .into_iter()
        .flatten()
    {
        let parts = field.as_array().ok_or("borrowed address layout")?;
        let word = |index: usize| {
            parts
                .get(index)
                .and_then(polytime_core::json::Value::as_u64)
                .and_then(|word| words.get(word.to_usize_or_max()))
                .copied()
                .ok_or("borrowed address word")
        };
        let offset = |index: usize| {
            parts
                .get(index)
                .and_then(polytime_core::json::Value::as_i64)
                .ok_or("borrowed address offset")
        };
        held.push((
            memory.expose_provenance().to_u64()
                + word(0)?.wrapping_add_signed(offset(1)?),
            word(2)?.wrapping_add_signed(offset(3)?),
        ));
    }
    mark("allocated");
    // A class stage reads its runtime word from its own port.
    let runtime_bytes = plan
        .runtime
        .as_ref()
        .map(|runtime| words[runtime.word.to_usize()].to_le_bytes());
    let stage = &deployed.prepared.stages[ordinal];
    let mut dirty = execution
        .dirty
        .lock()
        .map_err(|_| "resident output state requires an available lock")?;
    let mut resident = deployed
        .resident
        .lock()
        .map_err(|_| "resident executor requires an available lock")?;
    resident.place(
        ordinal,
        &inputs
            .iter()
            .map(|port| {
                (
                    port.identity,
                    port.bytes.to_u64(),
                    matches!(port.residency, InputResidency::ReadOnly),
                )
            })
            .collect::<Vec<_>>(),
    );
    // Fresh ports the traced call wrote from first byte to last take no
    // clearing on the device.
    for (index, fresh) in plan.fresh.iter().enumerate() {
        let written = plan
            .stage
            .pointer(&format!("/fresh/{}/written", fresh.allocation))
            .and_then(polytime_core::json::Value::as_array)
            .and_then(|span| {
                Some((span.first()?.as_u64()?, span.get(1)?.as_u64()?))
            });
        if written == Some((0, fresh.capacity))
            && crate::offload::settings().resident_whole
        {
            resident.mark_whole_output(ordinal, plan.outputs.len() + index);
        }
    }
    mark("locked");
    let mut device_inputs = vec![false; inputs.len()];
    let mut unwritten = vec![false; inputs.len()];
    let mut opened_pages: Vec<Option<Vec<(u64, u64)>>> =
        vec![None; inputs.len()];
    // The open sequence once this call's inputs are read: later openings
    // belong to its outputs.
    let mut opened_mark = 0;
    if execution.lazy {
        for (index, port) in inputs.iter().enumerate() {
            let (address, bytes) = (port.address, port.bytes);
            let end = address.saturating_add(bytes.to_u64());
            let intersects = dirty.iter().any(|held| {
                address < held.address.saturating_add(held.bytes.to_u64())
                    && held.address < end
            });
            if !intersects {
                if bytes >= 1 << 16
                    && port.residency != InputResidency::ReadOnly
                    && residency_trace()
                {
                    ::wasm_direct_core::tracing::info!(
                        "Polytime resident call input stage={ordinal} \
                         port={index} bytes={bytes} residency={:?} dirty=false",
                        port.residency
                    );
                }
                continue;
            }
            // Rows an earlier call wrote into this mutable input stay in its
            // device allocation; the call reads them there.
            // An earlier call's output of the same tensor stays in the
            // allocation the latest generation names; the call reads it there
            // when that allocation keeps this input's layout.
            // A wider layout of the same tensor (a call crossing into a
            // wider class) takes those rows by one device copy.
            if port.device_writable
                && dirty
                    .iter()
                    .filter(|held| {
                        address
                            < held.address.saturating_add(held.bytes.to_u64())
                            && held.address < end
                    })
                    .all(|held| held.port_base == address)
                && (dirty
                    .iter()
                    .filter(|held| {
                        address
                            < held.address.saturating_add(held.bytes.to_u64())
                            && held.address < end
                    })
                    .all(|held| {
                        !held.input
                            || resident.input_layouts_agree(
                                held.stage, held.port, ordinal, index,
                            )
                    })
                    && resident
                        .can_reuse_mutable_input(ordinal, index, address)
                    || resident
                        .relayout_mutable_input(ordinal, index, address)?)
            {
                // The held pieces now come back through this call's layout.
                for held in dirty.iter_mut().filter(|held| {
                    address < held.address.saturating_add(held.bytes.to_u64())
                        && held.address < end
                }) {
                    *held = DirtyOutput {
                        stage: ordinal,
                        port: index,
                        port_bytes: bytes.max(held.port_bytes),
                        input: true,
                        ..*held
                    };
                }
                device_inputs[index] = true;
                continue;
            }
            let same_output = dirty
                .iter()
                .any(|held| held.address == address && held.bytes >= bytes);
            if bytes >= 1 << 16 && residency_trace() {
                ::wasm_direct_core::tracing::info!(
                    "Polytime resident call input stage={ordinal} port={index} \
                     bytes={bytes} writable={} same_output={same_output} \
                     reuse={}",
                    port.device_writable,
                    resident.can_reuse_device_input(
                        ordinal,
                        index,
                        address,
                        bytes.to_u64()
                    )
                );
            }
            // One earlier output record holds every byte: the call reads its
            // device tensor.
            if !port.device_writable
                && same_output
                && resident.can_reuse_device_input(
                    ordinal,
                    index,
                    address,
                    bytes.to_u64(),
                )
            {
                if resident.output_shares_input_block(ordinal, index) {
                    execution.materialize(
                        &mut dirty,
                        &mut **resident,
                        address,
                        bytes,
                    )?;
                }
                device_inputs[index] = true;
            } else {
                execution.materialize(
                    &mut dirty,
                    &mut **resident,
                    address,
                    bytes,
                )?;
            }
        }
        // A host-held input whose pages stayed closed or sealed since its
        // previous call holds the bytes that call read; its device copy
        // stands. The runtime and the driver read every other host-held
        // input in place: its inner pages hold no record now, and a
        // neighbor's record closes its first or last page at times.
        // Every input is judged before the runtime opens any page: inputs of
        // one page share it.
        for (index, port) in inputs
            .iter()
            .enumerate()
            .filter(|&(index, _)| !device_inputs[index])
        {
            unwritten[index] = match port.residency {
                // A replay's copy of a live constant reads the device tensor
                // an earlier replay left, as serving holds the constant.
                InputResidency::ReadOnly => {
                    execution.unwritten(port.identity, port.bytes.to_u64())
                        || (port.identity != port.address
                            && resident.holds_input(
                                ordinal,
                                index,
                                port.identity,
                            ))
                }
                InputResidency::HostUpdated => {
                    execution.unwritten(port.address, port.bytes.to_u64())
                        && resident.input_current(
                            ordinal,
                            index,
                            port.address,
                            port.bytes.to_u64(),
                        )
                        || (port.identity != port.address
                            && resident.input_current(
                                ordinal,
                                index,
                                port.identity,
                                port.bytes.to_u64(),
                            ))
                }
                _ => false,
            };
            // A wide host-updated input that met writes compares the pages
            // opened since its last call alone.
            if !unwritten[index]
                && matches!(port.residency, InputResidency::HostUpdated)
                && port.bytes >= CHANGED_PAGES_BYTES
                && crate::offload::settings().opened_pages
                && resident.input_current(
                    ordinal,
                    index,
                    port.address,
                    port.bytes.to_u64(),
                )
            {
                opened_pages[index] =
                    execution.written_ranges(port.address, port.bytes.to_u64());
            }
        }
        if constants.is_some() && crate::offload::settings().resident_trace {
            for (index, port) in inputs.iter().enumerate() {
                if port.bytes < 1 << 16 {
                    continue;
                }
                ::wasm_direct_core::tracing::info!(
                    "Polytime replay input stage={ordinal} port={index} \
                     residency={:?} bytes={} live={} device={} unwritten={} \
                     held={}",
                    port.residency,
                    port.bytes,
                    port.identity != port.address,
                    device_inputs[index],
                    unwritten[index],
                    resident.holds_input(ordinal, index, port.identity)
                );
            }
        }
        for (index, port) in inputs
            .iter()
            .enumerate()
            .filter(|&(index, _)| !device_inputs[index] && !unwritten[index])
        {
            if execution.open_edges(port.address, port.bytes.to_u64())
                && protect::tracing()
                && protect::SITES[protect::EDGE].load(Ordering::Relaxed) < 200
            {
                ::wasm_direct_core::tracing::info!(
                    "Polytime input edge opens: stage {ordinal} port {index} \
                     {:?} at {:#x} + {} watched {:?} current {}",
                    port.residency,
                    port.address,
                    port.bytes,
                    execution
                        .watched
                        .lock()
                        .ok()
                        .and_then(|watched| watched.get(&port.address).cloned())
                        .map(|entry| (entry.bytes, entry.seq, entry.epoch)),
                    resident.input_current(
                        ordinal,
                        index,
                        port.address,
                        port.bytes.to_u64()
                    )
                );
            }
        }
        mark("judged");
        opened_mark = execution.open_mark();
        for output in &outputs {
            let (address, end) =
                (output.address, output.address + output.bytes.to_u64());
            // Held outputs keep their own tensor allocations; only bytes this
            // output overlaps in part come back first.
            let preserved = dirty
                .iter()
                .copied()
                .filter(|held| {
                    let held_end =
                        held.address.saturating_add(held.bytes.to_u64());
                    address < held_end
                        && held.address < end
                        && !(address <= held.address && held_end <= end)
                })
                .collect::<Vec<_>>();
            for held in preserved {
                execution.materialize(
                    &mut dirty,
                    &mut **resident,
                    held.address,
                    held.bytes,
                )?;
            }
        }
    }
    mark("opened");
    let mut changed = BTreeMap::new();
    for (index, port) in inputs
        .iter()
        .enumerate()
        .filter(|(_, port)| port.device_writable)
    {
        // An exact bucket's traced runs are the bytes the device writes.
        let runs = &plan.inputs[index].runs;
        if plan.runtime.is_none() && !runs.is_empty() {
            let bytes = port.bytes.to_u64();
            changed.insert(
                index,
                runs.iter()
                    .filter(|&&(lo, _)| lo < bytes)
                    .map(|&(lo, hi)| (lo, hi.min(bytes) - lo))
                    .collect::<Vec<_>>(),
            );
            continue;
        }
        let (start, end) = port.written.unwrap_or((0, port.bytes.to_u64()));
        changed.insert(index, vec![(start, end.saturating_sub(start))]);
    }
    let host = |port: &CallPort| unsafe {
        std::slice::from_raw_parts(
            core::ptr::with_exposed_provenance(port.address.to_usize_or_max()),
            port.bytes,
        )
    };
    let mut scratch = execution
        .scratch
        .lock()
        .map_err(|_| "resident scratch requires an available lock")?;
    let (mutables, output_storage) = scratch.entry(ordinal).or_default();
    mutables.resize_with(inputs.len(), Vec::new);
    output_storage.resize_with(outputs.len(), Vec::new);
    // A wide output apart from every other port of a call that holds no
    // device bytes back, downloaded whole, takes its bytes in place. A wide
    // mutable input apart from every other port takes the rows the device
    // writes back into its guest bytes in place, and its other bytes stand
    // as the call read them. One sweep over the ports in address order
    // finds the ports that meet another.
    let mut direct = outputs
        .iter()
        .enumerate()
        .map(|(index, port)| {
            !execution.lazy
                && port.bytes.to_u64() >= DIRECT_OUTPUT_BYTES
                && resident.downloads_cover(ordinal, index, port.bytes.to_u64())
        })
        .collect::<Vec<_>>();
    let mut in_place = inputs
        .iter()
        .zip(&device_inputs)
        .map(|(port, &device)| {
            !execution.lazy
                && !device
                && port.device_writable
                && port.bytes.to_u64() >= DIRECT_OUTPUT_BYTES
        })
        .collect::<Vec<_>>();
    if direct.iter().chain(&in_place).any(|&direct| direct) {
        // The ports of the stage's last call meet as these do while their
        // spans stand.
        let placed = inputs
            .iter()
            .chain(&outputs)
            .map(|port| (port.address, port.bytes.to_u64()))
            .collect::<Vec<_>>();
        let mut meets = execution
            .meets
            .lock()
            .map_err(|_| "port meets require an available lock")?;
        let held = meets.entry(ordinal).or_default();
        if held.0 != placed {
            let mut spans = placed
                .iter()
                .enumerate()
                .map(|(index, &(address, bytes))| (address, bytes, index))
                .filter(|&(_, bytes, _)| bytes != 0)
                .collect::<Vec<_>>();
            spans.sort_unstable();
            let mut reach = 0;
            held.1.clear();
            for (at, &(address, bytes, index)) in spans.iter().enumerate() {
                let met = reach > address
                    || spans
                        .get(at + 1)
                        .is_some_and(|next| next.0 < address + bytes);
                reach = reach.max(address + bytes);
                if met {
                    held.1.push(index);
                }
            }
            held.0 = placed;
        }
        for &index in &held.1 {
            match index.checked_sub(inputs.len()) {
                Some(output) => direct[output] = false,
                None => in_place[index] = false,
            }
        }
    }
    for (((storage, port), &device), &in_place) in mutables
        .iter_mut()
        .zip(&inputs)
        .zip(&device_inputs)
        .zip(&in_place)
        .filter(|(((_, port), _), _)| port.device_writable)
    {
        storage.clear();
        // A device-resident mutable input keeps its rows in its device
        // allocation, and one in place takes them into its guest bytes;
        // either leaves its host bytes uncopied.
        if !device && !in_place {
            storage.extend_from_slice(host(port));
        }
    }
    for (storage, port) in output_storage.iter_mut().zip(&outputs) {
        storage.resize(port.bytes, 0);
    }
    mark("staged");
    let mut input_spans = inputs
        .iter()
        .zip(&device_inputs)
        .zip(&unwritten)
        .zip(&opened_pages)
        .map(|(((port, &device), &unwritten), opened)| InputTensor {
            identity: port.identity,
            bytes: host(port),
            residency: if device && port.device_writable {
                InputResidency::DeviceResidentMutable
            } else if device {
                InputResidency::DeviceResident
            } else {
                port.residency
            },
            zero_padded_prefix: port.bytes < port.capacity,
            unwritten,
            changed: opened.as_deref(),
        })
        .collect::<Vec<_>>();
    if let Some(bytes) = &runtime_bytes {
        input_spans.push(InputTensor {
            identity: classes::runtime_identity(ordinal),
            bytes,
            residency: InputResidency::HostUpdated,
            zero_padded_prefix: false,
            unwritten: false,
            changed: None,
        });
    }
    // A fresh port keeps one device tensor per stage and ordinal, whichever
    // guest allocation it lands in.
    let guest_outputs = plan.outputs.len();
    let mut output_spans = outputs
        .iter()
        .zip(output_storage.iter_mut())
        .enumerate()
        .map(|(index, (port, bytes))| OutputTensor {
            ordinal: index,
            identity: match index.checked_sub(guest_outputs) {
                // A fresh port's device tensor stands for its guest allocation:
                // a later call's input of the same bytes reads it there.
                Some(_) => port.address,
                None => port.address,
            },
            // SAFETY: a direct output's guest bytes stand apart from every
            // other port of the call, and the guest waits for the call.
            bytes: if direct[index] {
                unsafe {
                    std::slice::from_raw_parts_mut(
                        core::ptr::with_exposed_provenance_mut(
                            port.address.to_usize_or_max(),
                        ),
                        port.bytes,
                    )
                }
            } else {
                &mut bytes[..port.bytes]
            },
        })
        .collect::<Vec<_>>();
    let mut mutable_spans = inputs
        .iter()
        .zip(mutables.iter_mut())
        .enumerate()
        .filter(|(_, (port, _))| port.device_writable)
        .map(|(index, (port, bytes))| {
            let bytes = if in_place[index] {
                // SAFETY: an in-place mutable input's guest bytes stand
                // apart from every other port of the call, the call reads
                // them before the device writes its rows back, and the guest
                // waits for the call.
                unsafe {
                    std::slice::from_raw_parts_mut(
                        core::ptr::with_exposed_provenance_mut(
                            port.address.to_usize_or_max(),
                        ),
                        port.bytes,
                    )
                }
            } else {
                bytes.as_mut_slice()
            };
            (index, bytes)
        })
        .collect::<Vec<_>>();
    let mut deferred = vec![false; outputs.len()];
    let mut deferred_inputs = vec![false; inputs.len()];
    let heap_end = memory
        .expose_provenance()
        .to_u64()
        .saturating_add(execution.heap_end);
    if execution.lazy {
        // A stage that answers some calls with their CPU body completes
        // each call before the guest reads on: its outputs come back with
        // the call.
        let completes = deployed.guarded.contains(&ordinal);
        for (index, port) in outputs.iter().enumerate() {
            let stop = port.address + port.bytes.to_u64();
            let alias = inputs
                .iter()
                .chain(
                    outputs
                        .iter()
                        .enumerate()
                        .filter(|(other, _)| *other != index)
                        .map(|(_, other)| other),
                )
                .any(|other| {
                    port.address < other.address + other.bytes.to_u64()
                        && other.address < stop
                });
            let holds =
                held.iter().any(|&(at, _)| port.address <= at && at < stop);
            // A fresh port that holds no other fresh buffer's address stays
            // on the device as the guest's outputs do.
            let guarded = if index < plan.outputs.len() {
                stage.guarded_outputs.get(index).copied().unwrap_or(false)
            } else {
                true
            };
            let read = crate::offload::settings().eager_reads
                && execution
                    .read_outputs
                    .lock()
                    .is_ok_and(|read| read.contains(&(ordinal, index)));
            deferred[index] = guarded
                && !completes
                && !holds
                && !read
                && stop <= heap_end
                && !alias
                && resident.can_defer_output(ordinal, index);
            if port.bytes >= 1 << 16 && residency_trace() {
                ::wasm_direct_core::tracing::info!(
                    "Polytime resident call output stage={ordinal} \
                     port={index} bytes={} fresh={} guarded={guarded} \
                     holds={holds} heap={} alias={alias} defer={}",
                    port.bytes,
                    index >= plan.outputs.len(),
                    stop <= heap_end,
                    resident.can_defer_output(ordinal, index)
                );
            }
        }
        let invoked = protect::tracing().then(std::time::Instant::now);
        mark("prepared");
        if let Err(error) =
            resident.invoke(ordinal, &input_spans, &mut output_spans)
        {
            let stale = stale(&input_spans, &output_spans);
            return hand_back(
                execution,
                &mut dirty,
                &mut **resident,
                (&inputs, &outputs),
                &stale,
                error,
            );
        }
        mark("invoked");
        if let Some(invoked) = invoked {
            protect::INVOKE_NANOS.fetch_add(
                u64::try_from(invoked.elapsed().as_nanos()).unwrap_or(u64::MAX),
                Ordering::Relaxed,
            );
        }
        for (index, output) in output_spans.iter().enumerate() {
            deferred[index] &=
                resident.holds_output(ordinal, index, output.identity);
        }
        if residency_trace() {
            ::wasm_direct_core::tracing::info!(
                "Polytime resident call held stage={ordinal} deferred={:?} \
                 device_inputs={:?}",
                (0..outputs.len())
                    .filter(|&index| outputs[index].bytes >= 1 << 16)
                    .filter(|&index| deferred[index])
                    .collect::<Vec<_>>(),
                (0..inputs.len())
                    .filter(|&index| device_inputs[index])
                    .collect::<Vec<_>>()
            );
            TRACED_CALLS.fetch_add(1, Ordering::Relaxed);
        }
        // Rows a call writes into a mutable input stay in its device
        // allocation until the guest reads them or another layout needs them.
        for (index, port) in inputs
            .iter()
            .enumerate()
            .filter(|(_, port)| port.device_writable)
        {
            deferred_inputs[index] =
                port.address.saturating_add(port.bytes.to_u64()) <= heap_end
                    && resident.can_reuse_mutable_input(
                        ordinal,
                        index,
                        port.address,
                    );
            if device_inputs[index] && !deferred_inputs[index] {
                return Err(
                    "device-resident mutable input requires its device \
                            allocation"
                        .into(),
                );
            }
        }
        mutable_spans.retain(|(index, _)| !deferred_inputs[*index]);
        let returned = stale(&input_spans, &output_spans);
        let mut eager_spans = output_spans
            .iter_mut()
            .enumerate()
            .filter(|(index, _)| !deferred[*index])
            .map(|(_, output)| OutputTensor {
                ordinal: output.ordinal,
                identity: output.identity,
                bytes: &mut *output.bytes,
            })
            .collect::<Vec<_>>();
        if !eager_spans.is_empty() || !mutable_spans.is_empty() {
            if let Err(error) = resident.download_result_spans(
                ordinal,
                &mut eager_spans,
                &mut mutable_spans,
                &changed,
            ) {
                drop(eager_spans);
                return hand_back(
                    execution,
                    &mut dirty,
                    &mut **resident,
                    (&inputs, &outputs),
                    &returned,
                    error,
                );
            }
            mark("downloaded");
        }
        drop(eager_spans);
        for port in &outputs {
            let (address, stop) =
                (port.address, port.address + port.bytes.to_u64());
            let mut held = 0;
            while held < dirty.len() {
                let previous = dirty[held];
                let previous_stop =
                    previous.address.saturating_add(previous.bytes.to_u64());
                if address <= previous.address && previous_stop <= stop {
                    execution.change_pages(previous, false);
                    dirty.swap_remove(held);
                } else {
                    held += 1;
                }
            }
        }
        for (index, port) in outputs
            .iter()
            .enumerate()
            .filter(|(index, _)| deferred[*index])
        {
            let output = DirtyOutput {
                stage: ordinal,
                port: index,
                port_base: port.address,
                port_bytes: port.bytes,
                row_bytes: GUEST_READ_SPAN,
                address: port.address,
                bytes: port.bytes,
                input: false,
            };
            execution.change_pages(output, true);
            dirty.push(output);
        }
        for (index, port) in inputs
            .iter()
            .enumerate()
            .filter(|(index, _)| deferred_inputs[*index])
        {
            for &(start, length) in changed.get(&index).into_iter().flatten() {
                let end = (start + length).min(port.bytes.to_u64());
                if start >= end {
                    continue;
                }
                let (address, stop) =
                    (port.address + start, port.address + end);
                let mut held = 0;
                while held < dirty.len() {
                    let previous = dirty[held];
                    let previous_stop = previous
                        .address
                        .saturating_add(previous.bytes.to_u64());
                    if address <= previous.address && previous_stop <= stop {
                        execution.change_pages(previous, false);
                        dirty.swap_remove(held);
                    } else {
                        held += 1;
                    }
                }
                let mut rows = DirtyOutput {
                    stage: ordinal,
                    port: index,
                    port_base: port.address,
                    port_bytes: port.bytes,
                    row_bytes: GUEST_READ_SPAN,
                    address,
                    bytes: (end - start).to_usize_or_max(),
                    input: true,
                };
                // Pieces of one tensor this layout holds join into one record.
                while let Some(position) = dirty.iter().position(|held| {
                    held.input
                        && (held.port_base, held.stage, held.port)
                            == (rows.port_base, rows.stage, rows.port)
                        && held.address
                            <= rows.address.saturating_add(rows.bytes.to_u64())
                        && rows.address
                            <= held.address.saturating_add(held.bytes.to_u64())
                }) {
                    let held = dirty.swap_remove(position);
                    execution.change_pages(held, false);
                    let begin = held.address.min(rows.address);
                    let stop = held
                        .address
                        .saturating_add(held.bytes.to_u64())
                        .max(rows.address.saturating_add(rows.bytes.to_u64()));
                    rows = DirtyOutput {
                        address: begin,
                        bytes: (stop - begin).to_usize_or_max(),
                        port_bytes: rows.port_bytes.max(held.port_bytes),
                        ..rows
                    };
                }
                execution.change_pages(rows, true);
                dirty.push(rows);
            }
        }
        for (port, _) in
            inputs.iter().zip(&unwritten).filter(|(port, unwritten)| {
                !**unwritten
                    && matches!(port.residency, InputResidency::ReadOnly)
            })
        {
            execution.seal(port.identity, port.bytes.to_u64());
        }
        // A host-updated input of STABLE_INPUT_BYTES or more whose bytes two
        // calls in a row met unchanged seals as a read-only one does: the
        // next call reads its device copy while no host write reaches it.
        for (_, port) in inputs.iter().enumerate().filter(|&(index, port)| {
            !unwritten[index]
                && matches!(port.residency, InputResidency::HostUpdated)
                && port.bytes.to_u64() >= STABLE_INPUT_BYTES
                && port.identity == port.address
                && resident.input_unchanged(ordinal, index)
        }) {
            execution.seal(port.address, port.bytes.to_u64());
        }
        // Pages a host operation of this work still accesses hold no record.
        let shared = execution
            .host_ranges
            .lock()
            .map(|ranges| ranges.clone())
            .unwrap_or_default();
        for (start, end) in shared {
            if dirty.iter().any(|held| {
                held.address < end
                    && start < held.address.saturating_add(held.bytes.to_u64())
            }) {
                execution.materialize(
                    &mut dirty,
                    &mut **resident,
                    start,
                    (end - start).to_usize_or_max(),
                )?;
            }
        }
    } else {
        if let Err(error) = resident.invoke_and_download(
            ordinal,
            &input_spans,
            &mut output_spans,
            &mut mutable_spans,
            &changed,
        ) {
            let stale = stale(&input_spans, &output_spans);
            return hand_back(
                execution,
                &mut dirty,
                &mut **resident,
                (&inputs, &outputs),
                &stale,
                error,
            );
        }
    }
    drop(input_spans);
    drop(output_spans);
    drop(mutable_spans);
    for (((port, bytes), &deferred), &in_place) in inputs
        .iter()
        .zip(mutables.iter())
        .zip(&deferred_inputs)
        .zip(&in_place)
    {
        if port.device_writable && !deferred && !in_place {
            if execution.lazy {
                execution.open_span(
                    port.address,
                    port.bytes.to_u64(),
                    protect::COPY_BACK,
                );
                execution.forget(port.address, port.bytes.to_u64());
            }
            unsafe {
                std::slice::from_raw_parts_mut(
                    core::ptr::with_exposed_provenance_mut(
                        port.address.to_usize_or_max(),
                    ),
                    port.bytes,
                )
            }
            .copy_from_slice(bytes);
        }
    }
    for (((port, bytes), &deferred), &direct) in outputs
        .iter()
        .zip(output_storage.iter())
        .zip(&deferred)
        .zip(&direct)
    {
        if deferred || direct {
            continue;
        }
        if execution.lazy {
            execution.open_span(
                port.address,
                port.bytes.to_u64(),
                protect::COPY_BACK,
            );
            execution.forget(port.address, port.bytes.to_u64());
        }
        unsafe {
            std::slice::from_raw_parts_mut(
                core::ptr::with_exposed_provenance_mut(
                    port.address.to_usize_or_max(),
                ),
                port.bytes,
            )
        }
        .copy_from_slice(&bytes[..port.bytes]);
    }
    // The call leaves each fresh port's guest address where its CPU body
    // leaves the buffer's.
    for &(at, guest) in &held {
        if at < memory.expose_provenance().to_u64()
            || at + pointer
                > memory.expose_provenance().to_u64() + capacity.to_u64()
        {
            return Err(
                "a fresh port's address lies outside guest memory".into()
            );
        }
        if execution.lazy {
            execution.open_span(at, pointer, protect::COPY_BACK);
        }
        unsafe {
            std::slice::from_raw_parts_mut(
                core::ptr::with_exposed_provenance_mut(at.to_usize_or_max()),
                pointer.to_usize_or_max(),
            )
        }
        .copy_from_slice(&guest.to_le_bytes()[..pointer.to_usize_or_max()]);
    }
    // Pages holding this call's device bytes close; pages it left open.
    if execution.lazy {
        execution.settle(&mut dirty, &mut **resident)?;
        execution.calls.fetch_add(1, Ordering::Relaxed);
        // Host-held inputs stay watched from the point this call read them;
        // a page this call opened for its outputs ends the watch.
        for (index, port) in
            inputs.iter().enumerate().filter(|&(index, port)| {
                !device_inputs[index]
                    && matches!(
                        port.residency,
                        InputResidency::ReadOnly | InputResidency::HostUpdated
                    )
            })
        {
            if !unwritten[index] || (port.bytes.to_u64()) <= WATCH_RENEW_BYTES {
                // A read-only input watches the guest bytes its identity
                // names: a replica's copy of a live constant watches the
                // live constant.
                let watched =
                    if matches!(port.residency, InputResidency::ReadOnly) {
                        port.identity
                    } else {
                        port.address
                    };
                execution.watch(watched, port.bytes.to_u64(), opened_mark);
            }
        }
    }
    if context.protocol == Protocol::Words {
        unsafe {
            *arrival.file = 0;
        }
    }
    mark("settled");
    if let Some((started, mut marks)) = phases
        && let Ok(mut parts) = CALL_PARTS.lock()
    {
        // Per stage: calls and the summed microseconds at each mark, and
        // the guest's time since the stage's call before ("between"); every
        // call prints its own marks and every 8th call of a stage the means.
        let entry = parts
            .entry(ordinal)
            .or_insert_with(|| (0, vec![0; marks.len() + 1], None));
        let between = entry.2.map_or(0, |last: std::time::Instant| {
            started.duration_since(last).as_micros()
        });
        marks.push(("between", between));
        entry.1.resize(marks.len(), 0);
        entry.0 += 1;
        for (sum, (_, at)) in entry.1.iter_mut().zip(&marks) {
            *sum += *at;
        }
        entry.2 = Some(std::time::Instant::now());
        ::wasm_direct_core::tracing::info!(
            "Polytime call marks stage={ordinal} call={} us={marks:?}",
            entry.0
        );
        if entry.0 % 8 == 0 {
            ::wasm_direct_core::tracing::info!(
                "Polytime call parts stage={ordinal} calls={} mean_us={:?}",
                entry.0,
                marks
                    .iter()
                    .zip(&entry.1)
                    .map(|((name, _), sum)| (*name, sum / u128::from(entry.0)))
                    .collect::<Vec<_>>()
            );
        }
    }
    Ok(Outcome::Executed)
}

/// Calls the runtime declined to their source bodies.
static DECLINED: AtomicU64 = AtomicU64::new(0);

/// The page ranges of the latest [`SEAL_LOG`] seal losses, each with the
/// epoch it advanced to; lock-free, so the fault handler records into it.
struct SealLog {
    epochs: [AtomicU64; SEAL_LOG],
    firsts: [AtomicUsize; SEAL_LOG],
    lasts: [AtomicUsize; SEAL_LOG],
    next: AtomicUsize,
}

impl SealLog {
    const fn new() -> Self {
        Self {
            epochs: [const { AtomicU64::new(0) }; SEAL_LOG],
            firsts: [const { AtomicUsize::new(0) }; SEAL_LOG],
            lasts: [const { AtomicUsize::new(0) }; SEAL_LOG],
            next: AtomicUsize::new(0),
        }
    }

    fn record(&self, epoch: u64, first: usize, last: usize) {
        let slot = self.next.fetch_add(1, Ordering::AcqRel) % SEAL_LOG;
        self.epochs[slot].store(0, Ordering::Release);
        self.firsts[slot].store(first, Ordering::Release);
        self.lasts[slot].store(last, Ordering::Release);
        self.epochs[slot].store(epoch, Ordering::Release);
    }

    /// Whether every loss of epochs `(since, now]` is in the log and lies
    /// off pages `[first, last)`.
    fn clear_of(
        &self,
        since: u64,
        now: u64,
        first: usize,
        last: usize,
    ) -> bool {
        let wanted = now.saturating_sub(since);
        if wanted == 0 || wanted > SEAL_LOG.to_u64() {
            return wanted == 0;
        }
        // Each epoch of the span found at least once.
        let mut found = [false; SEAL_LOG];
        for slot in 0..SEAL_LOG {
            let epoch = self.epochs[slot].load(Ordering::Acquire);
            if epoch <= since || epoch > now {
                continue;
            }
            let (start, end) = (
                self.firsts[slot].load(Ordering::Acquire),
                self.lasts[slot].load(Ordering::Acquire),
            );
            if self.epochs[slot].load(Ordering::Acquire) != epoch {
                return false;
            }
            if start < last && first < end {
                return false;
            }
            found[(epoch - since - 1).to_usize_or_max()] = true;
        }
        found[..wanted.to_usize_or_max()].iter().all(|&held| held)
    }
}

/// Served calls whose residency decisions `--polytime-residency-decisions`
/// printed.
static TRACED_CALLS: AtomicU64 = AtomicU64::new(0);

/// Whether this call prints its residency decisions: the first 48 served
/// calls under `--polytime-residency-decisions`.
fn residency_trace() -> bool {
    TRACED_CALLS.load(Ordering::Relaxed) < 48
        && crate::offload::settings().residency_decisions
}

/// Per stage under `--polytime-resident-timing`: calls and summed microseconds
/// at each part of `execute_with`.
static CALL_PARTS: Mutex<CallParts> = Mutex::new(BTreeMap::new());

/// Per stage: calls, summed microseconds per part and the last report.
type CallParts = BTreeMap<usize, (u64, Vec<u128>, Option<std::time::Instant>)>;

/// Every (callee, reason) a declined call named so far.
static DECLINE_REASONS: Mutex<std::collections::BTreeSet<(u32, String)>> =
    Mutex::new(std::collections::BTreeSet::new());

/// The addresses of the call-site entries a binding hands the emitted image:
/// the register-protocol entry, the source-protocol entry and the host
/// access entry.
#[expect(
    clippy::as_conversions,
    reason = "a function item reaches its entry address through a pointer \
              cast alone"
)]
fn entry_words() -> [u64; 3] {
    [
        (resident_register_call as *const ()).addr().to_u64(),
        (resident_call as *const ()).addr().to_u64(),
        (resident_host_access as *const ()).addr().to_u64(),
    ]
}

/// The call-site entry of the machine-host lane: `file` is the guest
/// register file, the guest stack pointer among it.
unsafe extern "C" fn resident_call(
    file: *mut u64,
    memory: *mut u8,
    context: *const CallContext,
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
    unsafe { resident(Arrival { file, stack }, memory, context) }
}

/// The call-site entry of the linear call protocol: `file`
/// holds the argument registers the callee reads, `stack` the caller's guest
/// stack pointer.
unsafe extern "C" fn resident_register_call(
    file: *mut u64,
    memory: *mut u8,
    context: *const CallContext,
    stack: u64,
) -> u64 {
    unsafe { resident(Arrival { file, stack }, memory, context) }
}

unsafe fn resident(
    arrival: Arrival,
    memory: *mut u8,
    context: *const CallContext,
) -> u64 {
    let host = polytime_machine_host::NativeMachine::default();
    if context.is_null() {
        return u64::from(host.status_trapped);
    }
    let context = unsafe { &*context };
    let execution = &context.execution;
    // A call of a deployment that serves no bucket, or of one being
    // deployed, runs its source body at once.
    let phase = execution.phase.load(Ordering::Acquire);
    if !matches!(phase, SERVING | OBSERVING | PROFILING) {
        return host.status_declined;
    }
    let capacity = execution.capacity;
    if arrival.file.is_null() || memory.is_null() {
        return u64::from(host.status_trapped);
    }
    if phase != SERVING {
        if phase == OBSERVING || phase == PROFILING {
            let covering = profile::arrive(
                execution,
                context.ordinal,
                arrival.stack,
                context.caller,
            );
            if phase == OBSERVING
                && let Some(outer) = covering
                && execution.profile.selected(context.ordinal)
                && execution.covered_once(context.ordinal)
            {
                ::wasm_direct_core::tracing::info!(
                    "Polytime callee {} arrives inside the covering call of \
                     callee {}; this call stays unobserved",
                    context.callee,
                    execution.profile.records.get(outer).copied().unwrap_or(0)
                );
            }
            let covered = covering.is_some();
            if phase == OBSERVING
                && covered
                && let Ok(mut observed) = execution.observed.lock()
            {
                observed.covered.insert(context.ordinal);
            }
            // Each open call learns the row-computing candidates its calls
            // enter.
            if phase == OBSERVING
                && execution.profile.selected(context.ordinal)
                && execution.traces(context.ordinal)
                && let Ok(mut observed) = execution.observed.lock()
            {
                for outer in profile::enclosing(execution) {
                    observed
                        .inside
                        .entry(outer)
                        .or_default()
                        .insert(context.ordinal);
                }
            }
            // A command schedule holds operator rows: a candidate whose
            // closure computes zero rows keeps its CPU body untraced, and so
            // does a linear candidate bound for the profile alone.
            if phase == OBSERVING
                && !covered
                && execution.profile.selected(context.ordinal)
                && execution.traces(context.ordinal)
            {
                let started = std::time::Instant::now();
                let observed =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                        || observe(context, arrival, memory, capacity),
                    ));
                // The trace and capture stay out of every open call's time.
                profile::exclude(started.elapsed());
                match observed {
                    Ok(Ok(true)) => profile::cover(),
                    Ok(Ok(false)) => {}
                    Ok(Err(error)) => {
                        ::wasm_direct_core::tracing::warn!(
                            "Polytime observation of callee {}: {error}",
                            context.callee
                        );
                    }
                    Err(_) => {
                        ::wasm_direct_core::tracing::warn!(
                            "Polytime observation of callee {} panicked",
                            context.callee
                        );
                    }
                }
            }
        }
        return host.status_declined;
    }
    // A callee no served stage holds runs its CPU body at once.
    let held = execution
        .held
        .get(context.ordinal)
        .is_some_and(|held| held.load(Ordering::Acquire));
    if !held {
        execution.declined.fetch_add(1, Ordering::Relaxed);
        return host.status_declined;
    }
    let started = protect::tracing().then(std::time::Instant::now);
    let result =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
            let outcome = execute(context, arrival, memory, capacity);
            context.execution.reclose().and(outcome)
        }));
    if let Some(started) = started {
        protect::CALL_NANOS.fetch_add(
            u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }
    match result {
        Ok(Ok(Outcome::Executed)) => {
            if let Ok(mut answered) = execution.answered.lock() {
                answered.remove(&context.callee);
            }
            execution.served.fetch_add(1, Ordering::Relaxed);
            u64::from(host.status_returned)
        }
        Ok(Ok(Outcome::Answered(reason))) => {
            answered(execution, context.callee);
            execution.declined.fetch_add(1, Ordering::Relaxed);
            ::wasm_direct_core::tracing::debug!(
                "Polytime resident call of callee {} runs its source body: \
                 {reason}",
                context.callee
            );
            host.status_declined
        }
        Ok(Ok(Outcome::Declined(reason))) => {
            execution.declined.fetch_add(1, Ordering::Relaxed);
            let declined = DECLINED.fetch_add(1, Ordering::Relaxed);
            // The first decline of each callee and reason, then every
            // power-of-two count.
            let first = DECLINE_REASONS.lock().is_ok_and(|mut seen| {
                seen.insert((context.callee, reason.clone()))
            });
            if first || declined.is_power_of_two() || declined == 0 {
                ::wasm_direct_core::tracing::warn!(
                    "Polytime resident call of callee {} runs its source body \
                     ({} declined): {reason}",
                    context.callee,
                    declined + 1
                );
            }
            host.status_declined
        }
        Ok(Err(error)) => {
            ::wasm_direct_core::tracing::warn!(
                "Polytime resident call: {error}"
            );
            u64::from(host.status_trapped)
        }
        Err(_) => u64::from(host.status_trapped),
    }
}
