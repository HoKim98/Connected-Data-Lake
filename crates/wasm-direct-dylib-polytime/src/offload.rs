//! NPU deployment of the hinted calls of one image, derived during warm-up.
//!
//! `open` binds every hinted call site whose callee passes the static
//! portability scan. Until the deployment serves, each bound call runs its CPU
//! body: the first call of every bucket (the values of the words the callee
//! uses as values) is traced on the PolyASM interpreter
//! ([`polytime_fxb_compiler::hinted::Tracer`]) to learn the bytes each address
//! word names, and the guest bytes it reads and writes are captured for the
//! differential run. When the first guest work that made hinted calls ends,
//! a deployment thread compiles one EDF per callee and bucket, claims a free
//! NPU, loads the EDFs once, runs every captured call on the device against
//! its CPU result ([`admission`]) and then serves. A call outside the served
//! buckets runs its CPU body.

use alloc::{boxed::Box, format, string::String, vec, vec::Vec};
use std::{collections::BTreeMap, path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock, RwLock, atomic::{AtomicBool, AtomicPtr, AtomicU8, AtomicU32, AtomicU64,
        AtomicUsize, Ordering}}};
use polytime_fxb_compiler::{compile::PreparedOffloads,
    hinted::{FileBacking, FileRegion, FileTensor, ObservedBucket, PortKind,
        StagePlan, Tracer, bucket_key}};

use crate::object::OffloadBinding;

#[cfg(all(feature = "npu", target_os = "linux"))]
mod admission;
mod cache;
#[cfg(all(feature = "npu", target_os = "linux"))]
mod linear;
#[cfg(all(feature = "npu", target_os = "linux"))]
mod placed;
#[cfg(all(feature = "npu", target_os = "linux"))]
mod placement;
mod classes;
mod native;
mod protect;

use protect::{Busy, CLOSED, OPEN, PAGE, PageTable, SEALED};

/// Pages the fault handler opens for one runtime operation before
/// `Execution::settle` closes them again; more fall back to every record page.
const OPENED_SLOTS: usize = 64;

/// Pages the guest touched beside device bytes whose record pieces ride
/// along with every D2H.
const HOT_PAGES: usize = 256;

/// Stepped guest accesses the host-visibility trace reports.
const TRACED_STEPS: u64 = 4000;

/// Host-held inputs up to this size renew their watch at every call; wider
/// ones keep the seal epoch of their sealed pages.
const WATCH_RENEW_BYTES: u64 = 64 << 10;

/// Bytes one guest access to device-held output bytes brings back at least:
/// the aligned span around the access, within the dirty record.
const GUEST_READ_SPAN: usize = 64 << 10;

const OBSERVING: u8 = 0;
const DEPLOYING: u8 = 1;
const SERVING: u8 = 2;
const CPU_ONLY: u8 = 3;

/// Executions whose port callees observe warm-up: guest file reads name the
/// files a deployment maps address words to, and matter to them alone.
static OBSERVERS: AtomicUsize = AtomicUsize::new(0);

/// Executions alive in this process: host operations gate device bytes only
/// while one holds them.
static DEVICES: AtomicUsize = AtomicUsize::new(0);

/// Guest file reads of the observed warm-up: disjoint guest ranges by start,
/// and the path of each descriptor they read, resolved at its first read and
/// dropped at its close.
#[derive(Default)]
struct FileReads {
    regions: BTreeMap<u64, FileRegion>,
    paths: BTreeMap<i32, Option<PathBuf>>,
}

static FILE_READS: Mutex<FileReads> = Mutex::new(FileReads { regions: BTreeMap::new(), paths: BTreeMap::new() });

/// Record the file range one guest `pread` places in guest memory while an
/// execution observes warm-up; every other guest pays one atomic load.
pub(crate) fn observe_host_call(id: polyasm_format::syscall::Id, args: &[u64]) {
    use polyasm_format::syscall::Id;
    if OBSERVERS.load(Ordering::Acquire) == 0 { return; }
    match id {
        Id::PipePreadRaw => {}
        Id::PipeClose => {
            if let (Some(&fd), Ok(mut reads)) = (args.get(1), FILE_READS.lock()) {
                reads.paths.remove(&(fd as u32 as i32));
            }
            return;
        }
        _ => return,
    }
    let (Some(&fd), Some(&offset), Some(&guest), Some(&bytes)) =
        (args.get(1), args.get(2), args.get(3), args.get(4)) else { return };
    if bytes == 0 { return; }
    let Ok(mut reads) = FILE_READS.lock() else { return };
    let fd = fd as u32 as i32;
    let Some(path) = reads.paths.entry(fd)
        .or_insert_with(|| std::fs::read_link(format!("/proc/self/fd/{fd}")).ok()).clone() else { return };
    // Regions stay disjoint, so their ends ascend with their starts: the
    // overlapped ones are the last that start below `guest + bytes`.
    let overlapped = reads.regions.range(..guest + bytes).rev()
        .take_while(|(_, region)| region.guest + region.bytes > guest).map(|(&start, _)| start).collect::<Vec<_>>();
    for start in overlapped { reads.regions.remove(&start); }
    if bytes >= 1 << 20 {
        std::eprintln!("Polytime guest reads {bytes} bytes of {} at file offset {offset} into guest {guest:#x}",
            path.display());
    }
    reads.regions.insert(guest, FileRegion { guest, bytes, path, offset });
}

/// Bytes the host-call gate brings back around one operation's result slot:
/// every registered operation answers through a `Return` slot of at most one
/// page (the widest, a directory entry, holds 256 name bytes).
const RETURN_SPAN: u64 = 4096;

/// Guest ranges `(offset, bytes)` one registered host operation reads or
/// writes: its result slot and each buffer its arguments name. `None` for an
/// operation whose ranges its arguments leave open.
fn host_call_ranges(id: polyasm_format::syscall::Id, args: &[u64]) -> Option<Vec<(u64, u64)>> {
    use polyasm_format::syscall::Id;
    let span = |pointer: usize, bytes: usize| Some((*args.get(pointer)?, *args.get(bytes)?));
    let ret = (*args.first()?, RETURN_SPAN);
    Some(match id {
        Id::PipePreadRaw => vec![ret, span(3, 4)?],
        Id::PipePwriteRaw => vec![ret, span(1, 4)?],
        Id::PipeReadRaw | Id::SocketRecvRaw => vec![ret, span(2, 3)?],
        Id::PipeWriteRaw | Id::SocketSendRaw => vec![ret, span(1, 3)?],
        Id::FilesystemOpenFileRaw | Id::FilesystemOpenFileWithStatxRaw | Id::FilesystemStatxRaw
            | Id::FilesystemMkdirRaw | Id::FilesystemUnlinkRaw | Id::FilesystemRmdirRaw
            | Id::FilesystemStreamListdirRaw | Id::ClockFillRandomRaw | Id::SocketConnectUnixRaw
                => vec![ret, span(1, 2)?],
        Id::FilesystemReadLinkRaw | Id::FilesystemRenameRaw => vec![ret, span(1, 2)?, span(3, 4)?],
        Id::ProcessSpawnRaw => vec![ret, span(1, 2)?, span(3, 4)?, span(5, 6)?, span(7, 8)?, span(9, 10)?],
        Id::PipeCopyPiped | Id::PipeClose | Id::PipeGetMaxPipeSize | Id::PipeGetPipeSize
            | Id::SocketAcceptMultishotRaw | Id::SocketBindTcpRaw | Id::SocketConnectTcpRaw
            | Id::SocketBindUdpRaw | Id::SocketConnectUdpRaw
            | Id::SocketListen | Id::FilesystemFsync | Id::FilesystemFlock | Id::ClockWallClockNowRaw
            | Id::TimeSleepRaw | Id::ProcessStatus | Id::ProcessWait | Id::ProcessTerminate
            | Id::ProcessRelease => vec![ret],
        _ => return None,
    })
}

/// Bring device bytes back on every page one host operation reads or
/// writes, before the host serves it. The host and the kernel access those
/// pages in place, and the operation may finish after this call returns, so
/// the pages stay open and free of device records until the guest answers
/// its work. The rest stays on the device.
pub(crate) fn gate_host_call(id: polyasm_format::syscall::Id, args: &[u64], memory: *mut u8)
    -> Result<(), String>
{
    if DEVICES.load(Ordering::Acquire) == 0 { return Ok(()); }
    #[cfg(all(feature = "npu", target_os = "linux"))]
    linear::note_host_call(id, args, memory);
    let mut ranges = None;
    for execution in protect::registered() {
        if !execution.lazy || execution.guest_base.load(Ordering::Acquire) != memory as u64 { continue; }
        let named = ranges.get_or_insert_with(|| host_call_ranges(id, args).map(|ranges| ranges.into_iter()
            .filter(|&(_, bytes)| bytes != 0).map(|(offset, bytes)| {
                let start = (memory as u64).wrapping_add(offset);
                (start & !(PAGE - 1), start.saturating_add(bytes).saturating_add(PAGE - 1) & !(PAGE - 1))
            }).collect::<Vec<_>>()));
        let whole = (memory as u64, memory as u64 + execution.guest_bytes.load(Ordering::Acquire) as u64);
        {
            let mut shared = execution.host_ranges.lock().map_err(|_| "host range lock")?;
            match named {
                Some(named) => for &range in named.iter() { merge_range(&mut shared, range); },
                None => merge_range(&mut shared, whole),
            }
        }
        // The kernel may write these pages: sealed read-only inputs on them open.
        match named {
            Some(named) => for &range in named.iter() { execution.unseal(Some(range)); },
            None => execution.unseal(None),
        }
        let Some(deployed) = execution.deployed.get() else { continue };
        let _busy = Busy::enter();
        let mut dirty = execution.dirty.lock().map_err(|_| "resident output state requires an available lock")?;
        if dirty.is_empty() { continue; }
        let mut resident = deployed.resident.lock().map_err(|_| "resident executor requires an available lock")?;
        match named {
            Some(named) => for &(start, end) in named.iter() {
                execution.materialize(&mut dirty, &mut **resident, start, (end - start) as usize)?;
            },
            None => execution.materialize(&mut dirty, &mut **resident, 0, usize::MAX)?,
        }
        execution.settle(&mut dirty, &mut **resident)?;
    }
    Ok(())
}

/// Insert `[start, end)` into sorted disjoint ranges, joining those it
/// meets.
fn merge_range(ranges: &mut Vec<(u64, u64)>, (mut start, mut end): (u64, u64)) {
    if start >= end { return; }
    let first = ranges.partition_point(|&(_, stop)| stop < start);
    let mut last = first;
    while last < ranges.len() && ranges[last].0 <= end {
        start = start.min(ranges[last].0);
        end = end.max(ranges[last].1);
        last += 1;
    }
    ranges.splice(first..last, [(start, end)]);
}

/// Bind the hinted calls of one image: host-hinted callees a native kernel
/// agrees with ([`native`]) and NPU-hinted callees; an image whose calls
/// carry hints answers a module.
pub(crate) fn open(bytes: &[u8], output: &Path, lazy: bool, linear: bool)
    -> Result<Option<OffloadModule>, String> {
    let image = polytime_fxb_compiler::decode_image(bytes)?;
    let native = native::open(bytes, &image);
    let device = if polytime_fxb_compiler::hinted::carries_hint(&image, polyasm_format::ir::Architecture::Npu) {
        match open_device(bytes, image, output, lazy, linear) {
            Ok(device) => device,
            Err(error) if native.is_some() => {
                std::eprintln!("Polytime NPU offload: {error}; NPU-hinted calls use their source bodies");
                None
            }
            Err(error) => return Err(error),
        }
    } else { None };
    Ok(match (device, native) {
        (device, None) => device,
        (Some(mut device), Some(native)) => {
            // Port bindings stay first: the emitted access gates read the
            // first binding.
            device.bindings.extend_from_slice(native.bindings());
            device.native = Some(native);
            Some(device)
        }
        (None, Some(native)) => Some(OffloadModule { _contexts: Vec::new(), bindings: native.bindings().to_vec(),
            execution: None, #[cfg(all(feature = "npu", target_os = "linux"))] linear: None, native: Some(native) }),
    })
}

#[cfg(not(all(feature = "npu", target_os = "linux")))]
fn open_device(_bytes: &[u8], _image: polytime::RuntimeImage, _output: &Path, _lazy: bool, _linear: bool)
    -> Result<Option<OffloadModule>, String> {
    Err("resident NPU deployment requires Linux and the npu build feature".into())
}

/// Bind the NPU-hinted calls of one image.
#[cfg(all(feature = "npu", target_os = "linux"))]
fn open_device(bytes: &[u8], image: polytime::RuntimeImage, output: &Path, lazy: bool, linear: bool)
    -> Result<Option<OffloadModule>, String> {
    let source = polytime_fxb_compiler::source::SourcePlan::discover(&image)?;
    let (callees, refused) = polytime_fxb_compiler::hinted::hinted_callees(&image, &source)?;
    for (record, reason) in &refused {
        std::eprintln!("Polytime hinted callee {record} keeps its CPU body: {reason}");
    }
    let (held, callees): (Vec<_>, Vec<_>) = callees.into_iter()
        .partition(|callee| callee.class == polytime_fxb_compiler::hinted::CalleeClass::Linear);
    if !linear {
        for callee in &held {
            std::eprintln!("Polytime hinted callee {} keeps its CPU body: the linear class runs on the LLVM lane",
                callee.record);
        }
    }
    let linear = (linear && !held.is_empty()).then(|| linear::open(bytes, &image, &held)).transpose()?;
    let hint_calls = source.hint_calls().copied().collect::<Vec<_>>();
    let entries = callees.iter().filter_map(|callee| hint_calls.iter()
        .position(|call| call.callee_record == callee.record).map(|ordinal| (callee.record, ordinal)))
        .collect();
    if callees.is_empty() && linear.is_none() { return Ok(None); }
    let heap_end = polytime_core::geometry::stack_base_for(image.pointer_width())
        .unwrap_or_else(|| image.memory_bytes());
    // Device bytes stay on the device behind closed guest pages; the fault
    // handler brings them back where the CPU touches them.
    let lazy = lazy && !callees.is_empty() && protect::install().inspect_err(|error|
        std::eprintln!("Polytime host visibility: {error}; resident outputs come back after each call")).is_ok();
    let execution = Arc::new(Execution {
        bytes: bytes.to_vec(), output: output.to_path_buf(), entries, tracer: OnceLock::new(), image: Arc::new(image),
        phase: AtomicU8::new(OBSERVING), observed: Mutex::new(Observed::default()),
        deployed: OnceLock::new(), dirty: Mutex::new(Vec::new()), scratch: Mutex::new(BTreeMap::new()),
        guest_base: AtomicU64::new(0), guest_bytes: AtomicUsize::new(0),
        page_tables: Mutex::new(PageTables::default()), page_pointer: AtomicPtr::new(core::ptr::null_mut()),
        page_count: AtomicUsize::new(0), table: AtomicPtr::new(core::ptr::null_mut()),
        touched: Mutex::new(Vec::new()), opened: [const { AtomicUsize::new(0) }; OPENED_SLOTS],
        opened_count: AtomicUsize::new(0), host_ranges: Mutex::new(Vec::new()), watched: Mutex::new(BTreeMap::new()),
        hot: Mutex::new(Vec::new()), rides: Mutex::new(BTreeMap::new()),
        seal_epoch: AtomicU64::new(0), calls: AtomicU64::new(0), answers: AtomicU64::new(0),
        reported: Mutex::new([0; 7]),
        heap_end, lazy, observing: AtomicBool::new(!callees.is_empty()),
    });
    DEVICES.fetch_add(1, Ordering::AcqRel);
    if !callees.is_empty() && OBSERVERS.fetch_add(1, Ordering::AcqRel) == 0 {
        // Descriptors closed while the count stood at zero may name other
        // files now.
        if let Ok(mut reads) = FILE_READS.lock() { reads.paths.clear(); }
    }
    if lazy && !protect::register(Arc::as_ptr(&execution)) {
        return Err("every host visibility slot holds another image".into());
    }
    let mut contexts = Vec::new();
    let mut bindings = Vec::new();
    for callee in &callees {
        for site in &callee.sites {
            let context = Box::new(CallContext { execution: execution.clone(), callee: callee.record });
            bindings.push(OffloadBinding {
                caller_record: site.caller_record, call_pc: site.call_pc,
                callee_record: site.callee_record,
                entry: resident_call as *const () as usize as u64,
                context: (&*context as *const CallContext) as usize as u64,
                host_access_entry: if lazy { resident_host_access as *const () as usize as u64 } else { 0 },
                host_access_pages: &execution.page_pointer as *const AtomicPtr<AtomicU32> as u64,
                host_access_base: &execution.guest_base as *const AtomicU64 as u64,
                host_access_page_count: &execution.page_count as *const AtomicUsize as u64,
                linear: false,
            });
            contexts.push(context);
        }
        std::eprintln!("Polytime hinted callee {} ({}) binds {} call sites; its buckets come from warm-up",
            callee.record, callee.entry, callee.sites.len());
    }
    // Port bindings lead: the emitted access gates read the first binding.
    #[cfg(all(feature = "npu", target_os = "linux"))]
    if let Some(linear) = &linear { bindings.extend_from_slice(linear.bindings()); }
    Ok(Some(OffloadModule { _contexts: contexts, bindings, execution: Some(execution),
        #[cfg(all(feature = "npu", target_os = "linux"))] linear, native: None }))
}

/// Lease RNGD cards for the compiled EDF placement through polylogy and open
/// one session per card in the ring order of the placement. The smallest EDF
/// member supplies the chip count and PE clusters per chip that every stage
/// shares; the port traffic of every stage is the workload the graph places
/// the cards for, so the placement with the best modelled step serves. Stages
/// of one chip whose file-backed constants (`footprint` bytes) exceed one
/// card take every free card, at least as many as the footprint needs.
#[cfg(all(feature = "npu", target_os = "linux"))]
fn claim_sessions(archive: &polytime_machine_npu::runtime::edf::FxbArchive, members: &[String], footprint: u64)
    -> Result<Vec<polytime_machine_npu::runtime::RngdSession>, String> {
    use polytime_machine_npu::runtime::{ClaimRequest, DeviceClaim, DriverConfig, claim::program_workload};
    let smallest = members.iter().min_by_key(|member| archive.member(member).map_or(u64::MAX, |span| span.length))
        .ok_or("NPU placement requires an EDF stage")?;
    let program = archive.read_stage(smallest)?;
    let programs = members.iter().map(|member| archive.read_stage(member)).collect::<Result<Vec<_>, _>>()?;
    let request = ClaimRequest { chips: program.chip_count, clusters_per_chip: program.clusters_per_chip };
    let claim = if program.chip_count == 1 {
        DeviceClaim::acquire_spread(request.clusters_per_chip, footprint, program_workload(&programs))
    } else {
        DeviceClaim::acquire_for(request, program_workload(&programs))
    }.map_err(|error| format!("device claim: {error}"))?;
    let template = DriverConfig { cache_programs: true, batch_runs: true, ..DriverConfig::default() };
    let mut sessions = claim.open_sessions(&template).map_err(|error| format!("device open: {error}"))?;
    for session in &mut sessions {
        session.configure_window().map_err(|error| format!("device window: {error}"))?;
    }
    Ok(sessions)
}

/// Bring up the claimed NPU and load every compiled EDF once: over the
/// chips of each stage, or, for stages of one chip on several cards, on
/// every card with the constants placed over them ([`placed`]).
#[cfg(all(feature = "npu", target_os = "linux"))]
fn load_resident(prepared: &PreparedOffloads, constants: &[(u64, u64, u64)])
    -> Result<Box<dyn ResidentExecution>, String> {
    use polytime_machine_npu::runtime::{edf::FxbArchive, resident::ResidentProgram};
    let bootstrap = polytime_machine_npu::runtime::pe_bootstrap::emit_image()?;
    let archive = FxbArchive::open(&prepared.output)?;
    let members = prepared.stages.iter().map(|stage| stage.edf_path.clone()).collect::<Vec<_>>();
    let footprint = constants.iter().map(|&(_, bytes, _)| bytes).fold(0u64, u64::saturating_add);
    let mut sessions = claim_sessions(&archive, &members, footprint)?;
    let spread = sessions.len() > 1 && members.iter().all(|member|
        archive.read_stage(member).is_ok_and(|edf| edf.chip_count == 1));
    // Peer-group ordinals, and with them the EDF chip indices, follow the
    // ring order of the lease.
    if sessions.len() > 1 && !spread {
        let ids = sessions.iter().enumerate().map(|(ordinal, session)| (ordinal as u32, session.config().chip))
            .collect::<Vec<_>>();
        for (ordinal, session) in sessions.iter_mut().enumerate() {
            let mut peers = ids.iter().filter(|(index, _)| *index != ordinal as u32)
                .map(|&(file_id, npu_id)| polytime_machine_npu::runtime::driver::PeerDescriptor {
                    file_id, npu_id, dram_addr: 0, dram_size: 0,
                }).collect::<Vec<_>>();
            session.set_peer_group(ordinal as u32, false, &mut peers)
                .map_err(|error| format!("device peers: {error}"))?;
        }
    }
    std::thread::scope(|scope| {
        let booting = sessions.iter_mut().map(|session| {
            let image = &bootstrap;
            scope.spawn(move || {
                session.upload_bootstrap(image).map_err(|error| format!("bootstrap upload: {error}"))?;
                session.start_pe().map_err(|error| format!("PE start: {error}"))
            })
        }).collect::<Vec<_>>();
        for boot in booting {
            boot.join().map_err(|_| String::from("PE startup thread completed with a panic"))??;
        }
        Ok::<_, String>(())
    })?;
    if !spread { return Ok(Box::new(ResidentProgram::load(archive, &members, sessions)?)); }
    let cards = sessions.len();
    let programs = std::thread::scope(|scope| {
        let loading = sessions.into_iter().map(|session| {
            let (output, members) = (&prepared.output, &members);
            scope.spawn(move || ResidentProgram::load(FxbArchive::open(output)?, members, vec![session]))
        }).collect::<Vec<_>>();
        loading.into_iter().map(|load| load.join().map_err(|_| String::from("card load thread completed with a panic"))?)
            .collect::<Result<Vec<_>, String>>()
    })?;
    let homes = placed::homes(constants, cards);
    let mut shares = vec![0u64; cards];
    for &(identity, bytes, _) in constants { if let Some(&card) = homes.get(&identity) { shares[card] += bytes; } }
    std::eprintln!("Polytime NPU deployment places {} constants ({footprint} bytes) over {cards} cards: {shares:?} bytes",
        constants.len());
    Ok(Box::new(placed::PlacedResident::new(programs, homes)))
}

#[cfg(all(feature = "npu", target_os = "linux"))]
impl ResidentExecution for polytime_machine_npu::runtime::resident::ResidentProgram {
    fn invoke_and_download(&mut self, stage: usize, inputs: &[InputTensor<'_>],
        outputs: &mut [OutputTensor<'_>], targets: &mut [(usize, &mut [u8])],
        ranges: &BTreeMap<usize, Vec<(u64, u64)>>) -> Result<(), String>
    {
        let inputs = resident_inputs(inputs);
        let mut outputs = resident_outputs(outputs);
        self.execute_and_download(stage, &inputs, &mut outputs, targets, ranges)
    }

    fn invoke(&mut self, stage: usize, inputs: &[InputTensor<'_>], outputs: &mut [OutputTensor<'_>])
        -> Result<(), String>
    {
        let inputs = resident_inputs(inputs);
        let mut outputs = resident_outputs(outputs);
        self.execute(stage, &inputs, &mut outputs)
    }

    fn download_results(&mut self, stage: usize, outputs: &mut [OutputTensor<'_>],
        targets: &mut [(usize, &mut [u8])]) -> Result<(), String>
    {
        let mut outputs = resident_outputs(outputs);
        self.download_results(stage, &mut outputs, targets)
    }

    fn download_result_spans(&mut self, stage: usize, outputs: &mut [OutputTensor<'_>],
        targets: &mut [(usize, &mut [u8])], ranges: &BTreeMap<usize, Vec<(u64, u64)>>)
        -> Result<(), String>
    {
        let mut outputs = resident_outputs(outputs);
        self.download_result_spans(stage, &mut outputs, targets, ranges)
    }

    fn download_output_range(&mut self, stage: usize, output: &mut OutputTensor<'_>,
        offset: u64, length: u64) -> Result<(), String>
    {
        use polytime_machine_npu::runtime::resident::OutputPort;
        let mut output = OutputPort { ordinal: output.ordinal, identity: output.identity,
            bytes: &mut *output.bytes };
        self.download_output_range(stage, &mut output, offset, length)
    }

    fn can_reuse_device_input(&self, stage: usize, port: usize, identity: u64, active_bytes: u64) -> bool {
        self.can_reuse_device_input(stage, port, identity, active_bytes)
    }

    fn can_defer_output(&self, stage: usize, port: usize) -> bool { self.can_defer_output(stage, port) }

    fn can_reuse_mutable_input(&self, stage: usize, port: usize, identity: u64) -> bool {
        self.can_reuse_mutable_input(stage, port, identity)
    }

    fn relayout_mutable_input(&mut self, stage: usize, port: usize, identity: u64) -> Result<bool, String> {
        polytime_machine_npu::runtime::resident::ResidentProgram::relayout_mutable_input(self, stage, port, identity)
    }

    fn invalidate(&mut self, identity: u64) {
        polytime_machine_npu::runtime::resident::ResidentProgram::invalidate(self, identity)
    }

    fn input_layouts_agree(&self, stage: usize, port: usize, other_stage: usize, other_port: usize) -> bool {
        self.input_layouts_agree(stage, port, other_stage, other_port)
    }

    fn download_input_range(&mut self, stage: usize, port: usize, identity: u64,
        bytes: &mut [u8], offset: u64, length: u64) -> Result<(), String>
    {
        self.download_input_range(stage, port, identity, bytes, offset, length)
    }

    fn output_shares_input_block(&self, stage: usize, port: usize) -> bool {
        self.output_shares_input_block(stage, port)
    }

    fn holds_output(&self, stage: usize, port: usize, identity: u64) -> bool {
        self.holds_output(stage, port, identity)
    }

    fn input_current(&self, stage: usize, port: usize, identity: u64, bytes: u64) -> bool {
        self.input_current(stage, port, identity, bytes)
    }

    fn download_pieces(&mut self, pieces: &[Piece]) -> Result<(), String> {
        use polytime_machine_npu::runtime::resident::HeldPiece;
        let held = pieces.iter().map(|piece| HeldPiece { stage: piece.stage, port: piece.port,
            identity: piece.identity, input: piece.input, bytes: piece.bytes, size: piece.size,
            offset: piece.offset, length: piece.length, marker: core::marker::PhantomData }).collect::<Vec<_>>();
        polytime_machine_npu::runtime::resident::ResidentProgram::download_pieces(self, &held)
    }

    fn release(&mut self, released: &dyn Fn(u64) -> bool) {
        polytime_machine_npu::runtime::resident::ResidentProgram::release(self, released)
    }

    fn flush(&mut self) -> Result<(), String> {
        polytime_machine_npu::runtime::resident::ResidentProgram::flush(self)
    }
}

#[cfg(all(feature = "npu", target_os = "linux"))]
fn resident_inputs<'a>(inputs: &'a [InputTensor<'a>])
    -> Vec<polytime_machine_npu::runtime::resident::InputPort<'a>>
{
    use polytime_machine_npu::runtime::resident::{InputPort, InputResidency as Residency};
    inputs.iter().enumerate().map(|(ordinal, input)| InputPort {
        ordinal, identity: input.identity, bytes: input.bytes,
        zero_padded_prefix: input.zero_padded_prefix, unwritten: input.unwritten,
        residency: match input.residency { InputResidency::HostUpdated => Residency::HostUpdated,
            InputResidency::ReadOnly => Residency::ReadOnly, InputResidency::Mutable => Residency::Mutable,
            InputResidency::DeviceResident => Residency::DeviceResident,
            InputResidency::DeviceResidentMutable => Residency::DeviceResidentMutable },
    }).collect()
}

#[cfg(all(feature = "npu", target_os = "linux"))]
fn resident_outputs<'a>(outputs: &'a mut [OutputTensor<'_>])
    -> Vec<polytime_machine_npu::runtime::resident::OutputPort<'a>>
{
    use polytime_machine_npu::runtime::resident::OutputPort;
    outputs.iter_mut().map(|output| OutputPort {
        ordinal: output.ordinal, identity: output.identity, bytes: &mut *output.bytes,
    }).collect()
}

pub(crate) struct InputTensor<'a> {
    pub identity: u64,
    pub bytes: &'a [u8],
    pub residency: InputResidency,
    pub zero_padded_prefix: bool,
    /// No host write reached these read-only bytes since the identity's
    /// previous call: every page stayed sealed.
    pub unwritten: bool,
}

#[derive(Copy, Clone)]
pub(crate) enum InputResidency { HostUpdated, ReadOnly, Mutable, DeviceResident, DeviceResidentMutable }

/// One device-held byte range of a tensor (`DirtyOutput`) to bring back.
#[derive(Clone, Copy)]
pub(crate) struct Piece {
    pub stage: usize,
    pub port: usize,
    pub identity: u64,
    pub input: bool,
    /// The tensor's host bytes.
    pub bytes: *mut u8,
    pub size: usize,
    pub offset: u64,
    pub length: u64,
}

pub(crate) struct OutputTensor<'a> {
    pub ordinal: usize,
    pub identity: u64,
    pub bytes: &'a mut [u8],
}

pub(crate) trait ResidentExecution: Send {
    /// The call about to run on `stage` names these input ports:
    /// `(identity, bytes, file-backed constant)`. An executor over several
    /// cards picks the card of the call here, before any other question
    /// about it.
    fn place(&mut self, _stage: usize, _ports: &[(u64, u64, bool)]) {}
    fn invoke_and_download(&mut self, stage: usize, inputs: &[InputTensor<'_>],
        outputs: &mut [OutputTensor<'_>], targets: &mut [(usize, &mut [u8])],
        ranges: &BTreeMap<usize, Vec<(u64, u64)>>) -> Result<(), String>
    {
        self.invoke(stage, inputs, outputs)?;
        self.download_result_spans(stage, outputs, targets, ranges)
    }
    fn invoke(&mut self, stage: usize, inputs: &[InputTensor<'_>],
        outputs: &mut [OutputTensor<'_>]) -> Result<(), String>;
    fn download_results(&mut self, stage: usize, outputs: &mut [OutputTensor<'_>],
        targets: &mut [(usize, &mut [u8])]) -> Result<(), String>;
    fn download_result_spans(&mut self, stage: usize, outputs: &mut [OutputTensor<'_>],
        targets: &mut [(usize, &mut [u8])], _ranges: &BTreeMap<usize, Vec<(u64, u64)>>)
        -> Result<(), String>
    {
        self.download_results(stage, outputs, targets)
    }
    fn download_output_range(&mut self, stage: usize, output: &mut OutputTensor<'_>,
        offset: u64, length: u64) -> Result<(), String>;
    fn can_reuse_device_input(&self, _stage: usize, _port: usize, _identity: u64,
        _active_bytes: u64) -> bool { false }
    fn can_defer_output(&self, _stage: usize, _port: usize) -> bool { false }
    fn can_reuse_mutable_input(&self, _stage: usize, _port: usize, _identity: u64) -> bool { false }
    /// Move a mutable input's latest device rows into this stage's layout on
    /// the device; answers whether that layout holds them now.
    fn relayout_mutable_input(&mut self, _stage: usize, _port: usize, _identity: u64) -> Result<bool, String> {
        Ok(false)
    }
    /// The device copy of `identity` stops matching the guest bytes.
    fn invalidate(&mut self, _identity: u64) {}
    fn input_layouts_agree(&self, _stage: usize, _port: usize, _other_stage: usize,
        _other_port: usize) -> bool { false }
    fn download_input_range(&mut self, _stage: usize, _port: usize, _identity: u64,
        _bytes: &mut [u8], _offset: u64, _length: u64) -> Result<(), String>
    {
        Err("resident executor holds no mutable input rows".into())
    }
    fn output_shares_input_block(&self, _stage: usize, _port: usize) -> bool { true }
    fn holds_output(&self, _stage: usize, _port: usize, _identity: u64) -> bool { false }
    /// Whether a host-updated input's device copy holds the identity's
    /// latest generation, so an unchanged call uploads nothing.
    fn input_current(&self, _stage: usize, _port: usize, _identity: u64, _bytes: u64) -> bool { false }
    /// Complete every device call the executor queued.
    fn flush(&mut self) -> Result<(), String> { Ok(()) }
    /// Bring several device-held pieces back, in one submission where the
    /// executor batches them.
    fn download_pieces(&mut self, pieces: &[Piece]) -> Result<(), String> {
        for piece in pieces {
            let host = unsafe { std::slice::from_raw_parts_mut(piece.bytes, piece.size) };
            if piece.input {
                self.download_input_range(piece.stage, piece.port, piece.identity, host, piece.offset, piece.length)?;
            } else {
                let mut span = OutputTensor { ordinal: piece.port, identity: piece.identity, bytes: host };
                self.download_output_range(piece.stage, &mut span, piece.offset, piece.length)?;
            }
        }
        Ok(())
    }
    /// Drop the host records of the tensor identities `released` selects.
    fn release(&mut self, _released: &dyn Fn(u64) -> bool) {}
}

/// Guest bytes one traced call reads from the host, and the bytes its CPU
/// body left, port by port of its stage plan.
#[derive(Clone, Default)]
struct Capture {
    /// Input ports: host bytes before the call; `None` for file-backed ports.
    before: Vec<Option<Vec<u8>>>,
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
    /// Hinted calls observed before this bucket's first call.
    sequence: u64,
}

#[derive(Default)]
struct CalleeObserved {
    /// A trace of this callee failed before any bucket was known.
    failure: Option<String>,
    /// (value words, address words) of the callee's traced calls, in trace
    /// order: a callee whose control flow follows its values reads and
    /// dereferences another set on each path.
    masks: Vec<(u64, u64)>,
    /// Buckets by [`variant_key`].
    buckets: BTreeMap<Vec<u64>, BucketObserved>,
    refused: BTreeMap<Vec<u64>, String>,
}

/// Key of one bucket among a callee's variants: its value words, its address
/// words, then the values of its value words.
pub(super) fn variant_key(words: &[u64], (values, addresses): (u64, u64)) -> Vec<u64> {
    let mut key = vec![values, addresses];
    key.extend(bucket_key(words, values));
    key
}

/// Guest ranges whose bytes complete the capture of the last traced call.
struct Pending {
    callee: u32,
    key: Vec<u64>,
    ranges: Vec<(bool, usize, u64, u64)>,
}

#[derive(Default)]
struct Observed {
    callees: BTreeMap<u32, CalleeObserved>,
    pending: Option<Pending>,
    /// File-backed constants of the warm-up's hinted calls, in the order
    /// the calls first name them: (host address, bytes, call).
    constants: Vec<(u64, u64, u64)>,
    named: std::collections::BTreeSet<u64>,
    /// Hinted calls observed so far.
    calls: u64,
    /// Hinted calls ran since the guest last answered a work.
    active: bool,
}

/// The served deployment: compiled stages, their plans and the device.
struct Deployed {
    prepared: PreparedOffloads,
    /// (callee, bucket key) → (stage ordinal, plan).
    plans: RwLock<BTreeMap<(u32, Vec<u64>), (usize, Arc<StagePlan>)>>,
    /// (value words, address words) and word count of each served variant
    /// of a callee.
    shapes: BTreeMap<u32, Vec<((u64, u64), usize)>>,
    /// Runtime word of each (callee, variant) whose stages serve capacity
    /// classes.
    runtime: BTreeMap<(u32, (u64, u64)), u32>,
    resident: Mutex<Box<dyn ResidentExecution>>,
}

struct Execution {
    bytes: Vec<u8>,
    image: Arc<polytime::RuntimeImage>,
    output: PathBuf,
    /// Ordinal of one hinted call of each callee among the image's hinted calls.
    entries: BTreeMap<u32, usize>,
    tracer: OnceLock<Result<Tracer, String>>,
    phase: AtomicU8,
    observed: Mutex<Observed>,
    deployed: OnceLock<Deployed>,
    dirty: Mutex<Vec<DirtyOutput>>,
    /// Per stage: host copies of mutable inputs and output bytes.
    scratch: Mutex<BTreeMap<usize, (Vec<Vec<u8>>, Vec<Vec<u8>>)>>,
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
    rides: Mutex<BTreeMap<(usize, usize, usize, bool), (u64, u64)>>,
    /// Advances whenever a sealed page opens.
    seal_epoch: AtomicU64,
    /// Device calls served: one single-step budget per page between two.
    calls: AtomicU64,
    answers: AtomicU64,
    reported: Mutex<[u64; 7]>,
    /// Guest offset where the heap ends and the stack window begins: device
    /// bytes below it reach the guest through closed pages only.
    heap_end: u64,
    lazy: bool,
    /// Port callees observe warm-up: guest file reads are recorded.
    observing: AtomicBool,
}

impl Execution {
    /// Warm-up ends: guest file reads leave this execution's concern.
    fn stop_observing(&self) {
        if self.observing.swap(false, Ordering::AcqRel) { OBSERVERS.fetch_sub(1, Ordering::AcqRel); }
    }
}

impl Drop for Execution {
    fn drop(&mut self) {
        self.stop_observing();
        DEVICES.fetch_sub(1, Ordering::AcqRel);
        protect::unregister(self);
    }
}

/// Guest bytes a device call wrote and the guest has not read back yet: an
/// output port, or rows of a mutable input the call wrote in place.
#[derive(Clone, Copy)]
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

/// One host-held input at the end of its latest call: every page closed or
/// sealed. A guest or kernel write to it opens a page first.
#[derive(Clone, Copy)]
struct Watched {
    bytes: u64,
    /// The page table's open sequence then.
    seq: u64,
    /// The seal epoch then when every page was sealed, else `u64::MAX`.
    epoch: u64,
}

/// The active page table and the tables emitted code may still read.
#[derive(Default)]
struct PageTables {
    active: Option<Box<PageTable>>,
    retired: Vec<Box<PageTable>>,
}

struct CallContext {
    execution: Arc<Execution>,
    callee: u32,
}

pub(crate) struct OffloadModule {
    _contexts: Vec<Box<CallContext>>,
    bindings: Vec<OffloadBinding>,
    execution: Option<Arc<Execution>>,
    #[cfg(all(feature = "npu", target_os = "linux"))]
    linear: Option<linear::LinearModule>,
    native: Option<native::NativeModule>,
}

impl OffloadModule {
    pub fn bindings(&self) -> &[OffloadBinding] { &self.bindings }
    pub fn call_count(&self) -> usize { self.bindings.len() }

    /// The guest answered one work: the first answer after traced hinted
    /// calls ends the warm-up and starts the deployment.
    pub fn answered(&self) {
        #[cfg(all(feature = "npu", target_os = "linux"))]
        if let Some(linear) = &self.linear { linear.answered(); }
        let Some(execution) = &self.execution else { return };
        // Host operations of the answered work have finished with its memory.
        if let Ok(mut shared) = execution.host_ranges.lock() { shared.clear(); }
        // Device calls the answered work queued finish before the next work.
        if let Some(deployed) = execution.deployed.get() {
            if let Ok(mut resident) = deployed.resident.lock() {
                if let Err(error) = resident.flush() { std::eprintln!("Polytime queued device calls: {error}"); }
            }
        }
        let answers = execution.answers.fetch_add(1, Ordering::Relaxed) + 1;
        if protect::tracing() && execution.deployed.get().is_some() {
            // Per answered work: device calls and their time, guest faults
            // and their time, single steps, protection changes.
            let now = [execution.calls.load(Ordering::Relaxed), protect::CALL_NANOS.load(Ordering::Relaxed),
                protect::FAULTS.load(Ordering::Relaxed), protect::FAULT_NANOS.load(Ordering::Relaxed),
                protect::STEPS.load(Ordering::Relaxed), protect::PROTECTS.load(Ordering::Relaxed),
                protect::INVOKE_NANOS.load(Ordering::Relaxed)];
            if let Ok(mut last) = execution.reported.lock() {
                let delta = core::array::from_fn::<u64, 7, _>(|index| now[index] - last[index]);
                *last = now;
                std::eprintln!("Polytime answer {answers}: {} device calls in {:.3} ms ({:.3} ms in the resident \
                    invocation), {} guest faults in {:.3} ms, \
                    {} single steps, {} protection changes, by site {:?}, faults by path {:?}", delta[0],
                    delta[1] as f64 / 1e6, delta[6] as f64 / 1e6, delta[2], delta[3] as f64 / 1e6, delta[4], delta[5],
                    protect::SITES.iter().map(|site| site.swap(0, Ordering::Relaxed)).collect::<Vec<_>>(),
                    protect::REASONS.iter().map(|reason| reason.swap(0, Ordering::Relaxed)).collect::<Vec<_>>());
            }
        }
        if protect::tracing() && execution.deployed.get().is_some() { execution.trace_hot(answers); }
        // Hot pages belong to the answered work: the next work heats the
        // pages its own accesses touch beside device bytes.
        if let Ok(mut hot) = execution.hot.lock() { hot.clear(); }
        if execution.lazy && execution.deployed.get().is_some() && answers.is_power_of_two() {
            std::eprintln!("Polytime host visibility after {answers} answers: {} page faults ({} outside records, \
                {} single steps), {} runtime page opens, {} protection changes", protect::FAULTS.load(Ordering::Relaxed),
                protect::SHARED.load(Ordering::Relaxed), protect::STEPS.load(Ordering::Relaxed),
                protect::OPENS.load(Ordering::Relaxed), protect::PROTECTS.load(Ordering::Relaxed));
        }
        let Ok(mut observed) = execution.observed.lock() else { return };
        let ended = core::mem::take(&mut observed.active)
            && observed.callees.values().any(|callee| !callee.buckets.is_empty());
        // The guest may reuse the bytes of the last traced call after it
        // answered; that call's capture stays incomplete.
        observed.pending = None;
        drop(observed);
        if ended && execution.phase.compare_exchange(OBSERVING, DEPLOYING, Ordering::AcqRel,
            Ordering::Acquire).is_ok() {
            execution.stop_observing();
            std::eprintln!("Polytime warm-up ends with the first answered work that made hinted calls; \
                the deployment starts");
            let execution = execution.clone();
            if let Err(error) = std::thread::Builder::new().name("polytime-npu-deploy".into())
                .spawn(move || deploy(&execution)) {
                std::eprintln!("Polytime deployment thread: {error}");
            }
        }
    }

    /// A guest work ends: device bytes it left come back.
    pub fn release_guest_memory(&self, memory: *mut u8, capacity: usize) -> Result<(), String> {
        #[cfg(all(feature = "npu", target_os = "linux"))]
        if let Some(linear) = &self.linear { linear.release_guest_memory(); }
        let Some(execution) = &self.execution else { return Ok(()) };
        if let Ok(mut observed) = execution.observed.lock() { observed.pending = None; }
        if !execution.lazy { return Ok(()); }
        if let Ok(mut shared) = execution.host_ranges.lock() { shared.clear(); }
        let Some(deployed) = execution.deployed.get() else { return Ok(()) };
        let _busy = Busy::enter();
        let mut dirty = execution.dirty.lock().map_err(|_| "resident output state requires an available lock")?;
        if dirty.is_empty() { return Ok(()); }
        let mut resident = deployed.resident.lock().map_err(|_| "resident executor requires an available lock")?;
        execution.materialize(&mut dirty, &mut **resident, memory as u64, capacity)?;
        execution.settle(&mut dirty, &mut **resident)
    }
}

impl Execution {
    fn tracer(&self) -> Result<&Tracer, String> {
        self.tracer.get_or_init(|| Tracer::new(&self.image, &self.bytes)).as_ref().map_err(Clone::clone)
    }

    fn establish_guest_memory(&self, memory: *mut u8, capacity: usize) -> Result<(), String> {
        if self.guest_base.load(Ordering::Acquire) == memory as u64
            && self.guest_bytes.load(Ordering::Acquire) == capacity { return Ok(()); }
        let mut tables = self.page_tables.lock().map_err(|_| "resident pages require an available lock")?;
        if self.guest_base.load(Ordering::Acquire) == memory as u64
            && self.guest_bytes.load(Ordering::Acquire) == capacity { return Ok(()); }
        let mut dirty = self.dirty.lock().map_err(|_| "resident output state requires an available lock")?;
        if !dirty.is_empty() {
            let deployed = self.deployed.get().ok_or("resident outputs require a deployment")?;
            let mut resident = deployed.resident.lock().map_err(|_| "resident executor requires an available lock")?;
            self.materialize(&mut dirty, &mut **resident, 0, usize::MAX)?;
            self.settle(&mut dirty, &mut **resident)?;
        }
        self.unseal(None);
        if let Ok(mut hot) = self.hot.lock() { hot.clear(); }
        let count = capacity.checked_add(PAGE as usize - 1).ok_or("guest page count")? / PAGE as usize;
        if tables.active.as_ref().is_none_or(|active| active.len() < count) {
            if let Some(active) = tables.active.take() { tables.retired.push(active); }
            tables.active = Some(Box::new(PageTable::new(count)));
        }
        let table = tables.active.as_ref().ok_or("resident page map")?;
        self.guest_bytes.store(capacity, Ordering::Release);
        self.page_count.store(count, Ordering::Release);
        self.table.store((&**table as *const PageTable).cast_mut(), Ordering::Release);
        self.page_pointer.store(table.starts.as_ptr().cast_mut(), Ordering::Release);
        self.guest_base.store(memory as u64, Ordering::Release);
        Ok(())
    }

    fn table(&self) -> Option<&PageTable> {
        let table = self.table.load(Ordering::Acquire);
        (!table.is_null()).then(|| unsafe { &*table })
    }

    /// Guest pages `[first, last)` of the host range `[address, address + bytes)`.
    fn pages_of(&self, address: u64, bytes: u64) -> Option<(usize, usize)> {
        let base = self.guest_base.load(Ordering::Acquire);
        let size = self.guest_bytes.load(Ordering::Acquire) as u64;
        let start = address.checked_sub(base)?;
        let end = start.checked_add(bytes)?.min(size);
        (start < end).then(|| ((start / PAGE) as usize, ((end - 1) / PAGE + 1) as usize))
    }

    fn change_pages(&self, output: DirtyOutput, add: bool) {
        let Some(table) = self.table() else { return };
        let Some((first, last)) = self.pages_of(output.address, output.bytes as u64) else { return };
        let change = |count: &AtomicU32| if add { count.fetch_add(1, Ordering::AcqRel); }
            else { count.fetch_sub(1, Ordering::AcqRel); };
        for page in first..last.min(table.len()) { change(&table.cover[page]); }
        if let Some((origin, _)) = self.pages_of(output.port_base, 1) {
            if let Some(count) = table.starts.get(origin) { change(count); }
        }
        if let Ok(mut touched) = self.touched.lock() { touched.push((first, last)); }
    }

    /// Open the closed pages of `[first, last)` for the runtime's own access;
    /// the next settle closes those that still hold device bytes.
    fn open_pages(&self, first: usize, last: usize, site: usize) -> bool {
        let Some(table) = self.table() else { return false };
        let mut opened = false;
        let base = self.guest_base.load(Ordering::Acquire);
        let last = last.min(table.len());
        let mut page = first;
        while page < last {
            if !table.is_closed(page) { page += 1; continue; }
            let start = page;
            while page < last && table.is_closed(page) { page += 1; }
            if protect::protect(base, start, page - start, OPEN, site) { table.set(start..page, OPEN); }
            opened = true;
            if let Ok(mut touched) = self.touched.lock() { touched.push((start, page)); }
        }
        opened
    }

    /// Open every closed page of the host range `[address, address + bytes)`.
    fn open_span(&self, address: u64, bytes: u64, site: usize) {
        if let Some((first, last)) = self.pages_of(address, bytes) { self.open_pages(first, last, site); }
    }

    /// Open the first and last page of a host range whose inner pages hold
    /// no device record.
    fn open_edges(&self, address: u64, bytes: u64) -> bool {
        let Some((first, last)) = self.pages_of(address, bytes) else { return false };
        let opened = self.open_pages(first, first + 1, protect::EDGE);
        (last > first + 1 && self.open_pages(last - 1, last, protect::EDGE)) || opened
    }

    /// Close again every page the fault handler opened for a runtime
    /// operation that ended before its own settle.
    fn reclose(&self) -> Result<(), String> {
        if self.opened_count.load(Ordering::Acquire) == 0 { return Ok(()); }
        let deployed = self.deployed.get().ok_or("closed guest pages require a deployment")?;
        let mut dirty = self.dirty.lock().map_err(|_| "resident output state requires an available lock")?;
        let mut resident = deployed.resident.lock().map_err(|_| "resident executor requires an available lock")?;
        self.settle(&mut dirty, &mut **resident)
    }

    /// The single step over `page` ended: the page closes again while it
    /// holds device bytes.
    fn close_stepped(&self, page: usize) {
        let Some(table) = self.table() else { return };
        if page < table.len() && table.covered(page) && table.state(page) == OPEN
            && protect::protect(self.guest_base.load(Ordering::Acquire), page, 1, CLOSED, protect::STEP) {
            table.set(page..page + 1, CLOSED);
        }
    }

    /// Whether no host write reached the input at `address` since its
    /// previous call: every page stayed closed or sealed since then.
    fn unwritten(&self, address: u64, bytes: u64) -> bool {
        let epoch = self.seal_epoch.load(Ordering::Acquire);
        let Ok(mut watched) = self.watched.lock() else { return false };
        let Some(entry) = watched.get_mut(&address).filter(|entry| entry.bytes == bytes) else { return false };
        if entry.epoch == epoch { return true; }
        let (Some(table), Some((first, last))) = (self.table(), self.pages_of(address, bytes)) else { return false };
        match table.kept(first..last.min(table.len()), entry.seq) {
            Some(sealed) => {
                if sealed { entry.epoch = epoch; }
                true
            }
            None => false,
        }
    }

    /// Record a host-held input at the end of its call: watched while every
    /// page is closed or sealed.
    fn watch(&self, address: u64, bytes: u64, seq: u64) {
        let (Some(table), Some((first, last))) = (self.table(), self.pages_of(address, bytes)) else { return };
        let Ok(mut watched) = self.watched.lock() else { return };
        match table.kept(first..last.min(table.len()), seq) {
            Some(sealed) => {
                let epoch = if sealed { self.seal_epoch.load(Ordering::Acquire) } else { u64::MAX };
                watched.insert(address, Watched { bytes, seq, epoch });
            }
            None => { watched.remove(&address); }
        }
    }

    /// The page table's open sequence now.
    fn open_mark(&self) -> u64 {
        self.table().map_or(0, |table| table.open_seq.load(Ordering::Acquire))
    }

    /// Seal the open pages of one read-only input that hold no device
    /// record; a write to them then faults once.
    fn seal(&self, address: u64, bytes: u64) {
        let (Some(table), Some((first, last))) = (self.table(), self.pages_of(address, bytes)) else { return };
        let base = self.guest_base.load(Ordering::Acquire);
        let last = last.min(table.len());
        let mut page = first;
        while page < last {
            if table.state(page) != OPEN || table.covered(page) { page += 1; continue; }
            let start = page;
            while page < last && table.state(page) == OPEN && !table.covered(page) { page += 1; }
            if protect::protect(base, start, page - start, SEALED, protect::SEAL) { table.set(start..page, SEALED); }
        }
    }

    /// Open the sealed pages of every watched input that meets the host
    /// range `[start, end)`; `None` opens all of them.
    fn unseal(&self, range: Option<(u64, u64)>) {
        let Some(table) = self.table() else { return };
        let base = self.guest_base.load(Ordering::Acquire);
        let Ok(mut watched) = self.watched.lock() else { return };
        let mut opened = false;
        watched.retain(|&address, entry| {
            let meets = range.is_none_or(|(start, end)| address < end && start < address.saturating_add(entry.bytes));
            if !meets { return true; }
            if let Some((first, last)) = self.pages_of(address, entry.bytes) {
                let last = last.min(table.len());
                let mut page = first;
                while page < last {
                    if table.state(page) != SEALED { page += 1; continue; }
                    let start = page;
                    while page < last && table.state(page) == SEALED { page += 1; }
                    opened = true;
                    if protect::protect(base, start, page - start, OPEN, protect::SEAL) { table.set(start..page, OPEN); table.stamp(start..page); }
                }
            }
            false
        });
        if opened { self.seal_epoch.fetch_add(1, Ordering::AcqRel); }
    }

    /// Close every touched page that holds device bytes and open every
    /// touched page that holds none. A page the kernel declines to close
    /// brings its device bytes back.
    fn settle(&self, dirty: &mut Vec<DirtyOutput>, resident: &mut dyn ResidentExecution) -> Result<(), String> {
        if !self.lazy { return Ok(()); }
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
                if let Some(pages) = self.pages_of(record.address, record.bytes as u64) { touched.push(pages); }
            }
        }
        if touched.is_empty() { return None; }
        touched.sort_unstable();
        let mut declined = None;
        let mut cursor = 0;
        for &(first, last) in touched.iter() {
            let (first, last) = (first.max(cursor), last.min(table.len()));
            if first >= last { continue; }
            cursor = last;
            // Pages that end open meet the guest: they carry a fresh stamp.
            let mut open_from = None;
            for page in first..=last {
                let open = page < last && !table.covered(page);
                match (open, open_from) {
                    (true, None) => open_from = Some(page),
                    (false, Some(start)) => { table.stamp(start..page); open_from = None; }
                    _ => {}
                }
            }
            let mut page = first;
            while page < last {
                let (want, have) = (table.covered(page), table.is_closed(page));
                if want == have { page += 1; continue; }
                let start = page;
                let mut sealed = false;
                while page < last && table.covered(page) == want && table.is_closed(page) == have {
                    sealed |= table.state(page) == SEALED;
                    page += 1;
                }
                // A sealed page that closes loses its seal.
                if sealed { self.seal_epoch.fetch_add(1, Ordering::AcqRel); }
                let state = if want { CLOSED } else { OPEN };
                if protect::protect(base, start, page - start, state, if want { protect::SETTLE_CLOSE } else { protect::SETTLE_OPEN }) {
                    table.set(start..page, state);
                } else if want && declined.is_none() {
                    declined = Some((base + start as u64 * PAGE, (page - start) * PAGE as usize));
                }
            }
        }
        touched.clear();
        declined
    }

    /// One fault at host address `address`: the records on its page come
    /// back and the page opens. `None` for an address outside the closed
    /// pages of this execution.
    fn resolve_fault(&self, address: u64, site: u64, context: *mut core::ffi::c_void) -> Option<protect::Fault> {
        if !self.lazy { return None; }
        let table = self.table()?;
        let (page, _) = self.pages_of(address, 1)?;
        if page >= table.len() { return None; }
        let base = self.guest_base.load(Ordering::Acquire);
        match table.state(page) {
            CLOSED => {}
            SEALED => {
                // A write reaches a read-only input: the page opens and the
                // inputs on it observe the write at their next call.
                if !protect::protect(base, page, 1, OPEN, protect::FAULT) { return Some(protect::Fault::Failed); }
                table.set(page..page + 1, OPEN); table.stamp(page..page + 1);
                self.seal_epoch.fetch_add(1, Ordering::AcqRel);
                return Some(protect::Fault::Resolved);
            }
            _ => return None,
        }
        if protect::busy() {
            // The runtime reads or writes host bytes it owns this call.
            if !protect::protect(base, page, 1, OPEN, protect::FAULT) { return Some(protect::Fault::Failed); }
            table.set(page..page + 1, OPEN);
            let slot = self.opened_count.fetch_add(1, Ordering::AcqRel);
            if let Some(entry) = self.opened.get(slot) { entry.store(page, Ordering::Release); }
            protect::OPENS.fetch_add(1, Ordering::Relaxed);
            return Some(protect::Fault::Resolved);
        }
        let _busy = Busy::enter();
        let started = protect::tracing().then(std::time::Instant::now);
        protect::FAULTS.fetch_add(1, Ordering::Relaxed);
        let resolved = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<bool, String> {
            let deployed = self.deployed.get().ok_or("closed guest pages require a deployment")?;
            let mut dirty = self.dirty.lock().map_err(|_| "resident output state requires an available lock")?;
            let mut resident = deployed.resident.lock().map_err(|_| "resident executor requires an available lock")?;
            let start = base + page as u64 * PAGE;
            let on_page = dirty.iter().filter(|held| held.address < start + PAGE
                && start < held.address.saturating_add(held.bytes as u64)).copied().collect::<Vec<_>>();
            let inside = on_page.iter().any(|held| held.address <= address
                && address < held.address.saturating_add(held.bytes as u64));
            if !inside {
                protect::SHARED.fetch_add(1, Ordering::Relaxed);
                self.heat(page);
            }
            // An access that reaches no record byte runs as one step over the
            // opened page; the page's device bytes stay on the device.
            // A fault inside a page reports the access's first byte; at a
            // page start the access may begin on the page before.
            let width = unsafe { protect::access_width(context) };
            let near = width.is_none_or(|width| {
                let reach = if address % PAGE == 0 { address.saturating_sub(width - 1) } else { address };
                on_page.iter().any(|held| held.address < address.saturating_add(width)
                    && reach < held.address.saturating_add(held.bytes as u64))
            });
            let now = self.calls.load(Ordering::Relaxed) + 1;
            let budget = !near && table.take_step(page, now);
            let reason = if inside { 0 } else if near { 1 } else if !budget { 2 } else { 3 };
            protect::REASONS[reason].fetch_add(1, Ordering::Relaxed);
            if budget
                && protect::protect(base, page, 1, OPEN, protect::STEP) {
                table.set(page..page + 1, OPEN); table.stamp(page..page + 1);
                if unsafe { protect::step(context, self, page) } {
                    if protect::tracing() { self.trace_step(page, address, site, &on_page); }
                    return Ok(true);
                }
                if protect::protect(base, page, 1, CLOSED, protect::STEP) { table.set(page..page + 1, CLOSED); }
            }
            if protect::tracing() {
                let count = protect::FAULTS.load(Ordering::Relaxed);
                if count <= 600 {
                    std::eprintln!("Polytime host visibility fault {count}: address {address:#x} instruction {site:#x} \
                        inside {inside} page records {:?}", on_page.iter().map(|held| (held.port_base, held.address,
                        held.bytes, held.stage, held.port, held.input)).collect::<Vec<_>>());
                }
            }
            self.materialize(&mut dirty, &mut **resident, start, PAGE as usize)?;
            self.settle(&mut dirty, &mut **resident)?;
            if table.is_closed(page) {
                if !protect::protect(base, page, 1, OPEN, protect::FAULT) { return Err("the kernel keeps the page closed".into()); }
                table.set(page..page + 1, OPEN); table.stamp(page..page + 1);
            }
            Ok(false)
        }));
        if let Some(started) = started {
            protect::FAULT_NANOS.fetch_add(started.elapsed().as_nanos() as u64, Ordering::Relaxed);
        }
        match resolved {
            Ok(Ok(_)) => Some(protect::Fault::Resolved),
            Ok(Err(error)) => {
                std::eprintln!("Polytime host visibility fault at {address:#x}: {error}");
                Some(protect::Fault::Failed)
            }
            Err(_) => Some(protect::Fault::Failed),
        }
    }

    /// Device bytes the guest is about to write in full stay on the device
    /// unread: their dirty records go, and their tensors' host records stop
    /// standing for the device. Records the range covers in part come back.
    fn overwrite(&self, dirty: &mut Vec<DirtyOutput>, resident: &mut dyn ResidentExecution,
        address: u64, bytes: usize) -> Result<(), String>
    {
        let end = address.saturating_add(bytes as u64);
        let mut index = 0;
        let mut replaced = Vec::new();
        while index < dirty.len() {
            let held = dirty[index];
            let stop = held.address.saturating_add(held.bytes as u64);
            if address <= held.address && stop <= end {
                self.change_pages(held, false);
                dirty.swap_remove(index);
                replaced.push(held.port_base);
            } else { index += 1; }
        }
        replaced.sort_unstable();
        replaced.dedup();
        for identity in replaced {
            // The tensor's other device-held pieces come back while its
            // allocation still stands for them; then the allocation stops.
            while let Some(piece) = dirty.iter().find(|held| held.port_base == identity).copied() {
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
    fn release(&self, dirty: &mut Vec<DirtyOutput>, resident: &mut dyn ResidentExecution,
        address: u64, bytes: usize) -> Result<(), String>
    {
        let end = address.saturating_add(bytes as u64);
        let mut index = 0;
        let mut released = Vec::new();
        while index < dirty.len() {
            let held = dirty[index];
            if held.port_base == address
                || (address <= held.address && held.address.saturating_add(held.bytes as u64) <= end) {
                self.change_pages(held, false);
                dirty.swap_remove(index);
                released.push(held.port_base);
            } else { index += 1; }
        }
        released.sort_unstable();
        released.dedup();
        for identity in released {
            while let Some(piece) = dirty.iter().find(|held| held.port_base == identity).copied() {
                self.materialize(dirty, resident, piece.address, piece.bytes)?;
            }
            resident.invalidate(identity);
        }
        Ok(())
    }

    /// Bring back every device-held byte of `[address, address + bytes)`,
    /// widened to the records' rows, in one submission; `usize::MAX` bytes
    /// names every record. The record pieces on pages the guest touched
    /// beside device bytes ([`Execution::hot`]) ride along in the same
    /// submission, so those pages open before the guest reaches them again.
    fn materialize(&self, dirty: &mut Vec<DirtyOutput>, resident: &mut dyn ResidentExecution,
        address: u64, bytes: usize) -> Result<(), String>
    {
        if bytes == 0 || dirty.is_empty() { return Ok(()); }
        let whole = bytes == usize::MAX;
        let end = address.saturating_add(bytes as u64);
        let mut segments = Vec::new();
        for (index, output) in dirty.iter().enumerate() {
            let stop = output.address.saturating_add(output.bytes as u64);
            if !whole && (address >= stop || output.address >= end) { continue; }
            let (mut begin, mut finish) = if whole { (output.address, stop) }
                else { (address.max(output.address), end.min(stop)) };
            if !whole {
                let row = output.row_bytes as u64;
                let relative = begin.checked_sub(output.port_base).ok_or("resident row start")?;
                begin = output.port_base + (relative / row) * row;
                let relative = finish.checked_sub(output.port_base).ok_or("resident row end")?;
                let remainder = relative % row;
                if remainder != 0 { finish = finish.checked_add(row - remainder).ok_or("resident row extent")?; }
                begin = begin.max(output.address);
                finish = finish.min(stop);
            }
            segments.push((index, begin, finish));
        }
        if segments.is_empty() { return Ok(()); }
        if !whole {
            let base = self.guest_base.load(Ordering::Acquire);
            let hot = self.hot.lock().map(|hot| hot.clone()).unwrap_or_default();
            let tracing = protect::tracing();
            for page in hot {
                let (start, stop) = (base + page as u64 * PAGE, base + (page as u64 + 1) * PAGE);
                for (index, output) in dirty.iter().enumerate() {
                    let (begin, finish) = (output.address.max(start),
                        output.address.saturating_add(output.bytes as u64).min(stop));
                    if begin < finish {
                        segments.push((index, begin, finish));
                        if tracing { self.note_ride(page, output, finish - begin); }
                    }
                }
            }
        }
        // One segment per record and contiguous range.
        segments.sort_unstable();
        let mut merged: Vec<(usize, u64, u64)> = Vec::with_capacity(segments.len());
        for (index, begin, finish) in segments {
            match merged.last_mut() {
                Some(last) if last.0 == index && begin <= last.2 => last.2 = last.2.max(finish),
                _ => merged.push((index, begin, finish)),
            }
        }
        let mut pieces = Vec::with_capacity(merged.len());
        for &(index, begin, finish) in &merged {
            let output = dirty[index];
            // The download writes these pages in place.
            self.open_span(begin, finish - begin, protect::MATERIALIZE);
            self.forget(begin, finish - begin);
            pieces.push(Piece { stage: output.stage, port: output.port, identity: output.port_base,
                input: output.input, bytes: output.port_base as *mut u8, size: output.port_bytes,
                offset: begin.checked_sub(output.port_base).ok_or("resident output offset")?,
                length: finish - begin });
        }
        resident.download_pieces(&pieces)?;
        // What each record keeps: its range less its segments.
        let mut kept = Vec::new();
        let mut at = merged.len();
        while at > 0 {
            let index = merged[at - 1].0;
            let mut first = at - 1;
            while first > 0 && merged[first - 1].0 == index { first -= 1; }
            let output = dirty.swap_remove(index);
            self.change_pages(output, false);
            let mut cursor = output.address;
            let stop = output.address.saturating_add(output.bytes as u64);
            for &(_, begin, finish) in &merged[first..at] {
                if cursor < begin { kept.push(DirtyOutput { address: cursor, bytes: (begin - cursor) as usize, ..output }); }
                cursor = cursor.max(finish);
            }
            if cursor < stop { kept.push(DirtyOutput { address: cursor, bytes: (stop - cursor) as usize, ..output }); }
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
            watched.retain(|&start, entry| end <= start || start.saturating_add(entry.bytes) <= address);
        }
    }

    /// `POLYTIME_HOST_VISIBILITY_TRACE`: one line per stepped guest access
    /// (guest offsets, the faulting instruction's object and offset, the
    /// records on its page).
    fn trace_step(&self, page: usize, address: u64, site: u64, on_page: &[DirtyOutput]) {
        let count = protect::STEPS.load(Ordering::Relaxed);
        if count > TRACED_STEPS { return; }
        let mut info = core::mem::MaybeUninit::<libc::Dl_info>::zeroed();
        let name = |text: *const libc::c_char| if text.is_null() { String::new() }
            else { unsafe { std::ffi::CStr::from_ptr(text) }.to_string_lossy().into_owned() };
        let (object, offset, symbol) = if unsafe { libc::dladdr(site as *const core::ffi::c_void, info.as_mut_ptr()) } != 0 {
            let info = unsafe { info.assume_init() };
            (name(info.dli_fname), site.wrapping_sub(info.dli_fbase as u64), name(info.dli_sname))
        } else { (String::new(), site, String::new()) };
        let base = self.guest_base.load(Ordering::Acquire);
        std::eprintln!("Polytime host visibility step {count}: answer {} call {} page {page} guest {:#x} \
            instruction {object}+{offset:#x} {symbol} records {:?}", self.answers.load(Ordering::Relaxed),
            self.calls.load(Ordering::Relaxed), address.wrapping_sub(base), on_page.iter().map(|held|
                (held.port_base.wrapping_sub(base), held.address.wrapping_sub(base), held.bytes, held.stage,
                    held.port, held.input)).collect::<Vec<_>>());
    }

    /// One record piece on hot `page` rides along with a D2H.
    fn note_ride(&self, page: usize, output: &DirtyOutput, bytes: u64) {
        if let Ok(mut rides) = self.rides.lock() {
            let entry = rides.entry((page, output.stage, output.port, output.input)).or_insert((0, 0));
            entry.0 += 1;
            entry.1 += bytes;
        }
    }

    /// `POLYTIME_HOST_VISIBILITY_TRACE`: the hot pages and the record pieces
    /// that rode along during the answered work.
    fn trace_hot(&self, answer: u64) {
        let hot = self.hot.lock().map(|hot| hot.clone()).unwrap_or_default();
        let rides = self.rides.lock().map(|mut rides| core::mem::take(&mut *rides)).unwrap_or_default();
        let (count, bytes) = rides.values().fold((0, 0), |(count, bytes), held| (count + held.0, bytes + held.1));
        std::eprintln!("Polytime hot pages after answer {answer}: {} pages {hot:?}; {count} riding pieces, {bytes} B; \
            by (page, stage, port, input): {:?}", hot.len(), rides.iter().collect::<Vec<_>>());
    }

    /// A guest access on `page` met device bytes beside the bytes it named.
    fn heat(&self, page: usize) {
        if let Ok(mut hot) = self.hot.lock() {
            if hot.binary_search(&page).is_err() {
                if hot.len() >= HOT_PAGES { hot.remove(0); }
                let position = hot.binary_search(&page).unwrap_or_else(|position| position);
                hot.insert(position, page);
            }
        }
    }
}

unsafe extern "C" fn resident_host_access(context: *const CallContext,
    address: u64, bytes: u64) -> u64
{
    let options = crate::global::machine_options();
    if context.is_null() { return u64::from(options.status_trapped); }
    let execution = unsafe { &(*context).execution };
    let _busy = Busy::enter();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut dirty = execution.dirty.lock().map_err(|_| "resident output state requires an available lock")?;
        if dirty.is_empty() { return Ok::<(), String>(()); }
        let deployed = execution.deployed.get().ok_or("resident outputs require a deployment")?;
        let mut resident = deployed.resident.lock().map_err(|_| "resident executor requires an available lock")?;
        // Bit 63 marks a range the guest writes in full before reading it,
        // bit 62 a range the guest returns to its allocator, bit 61 the end
        // of a bulk copy or fill, bit 60 a bulk range that stays open for the
        // copy or fill that follows; u64::MAX names the whole guest memory.
        let length = usize::try_from(bytes & ((1 << 60) - 1)).unwrap_or(usize::MAX);
        let bulk = bytes != u64::MAX && bytes >> 60 & 1 == 1;
        if bytes == u64::MAX {
            execution.materialize(&mut dirty, &mut **resident, 0, usize::MAX)?;
        } else if bytes >> 61 & 1 == 1 {
        } else if bytes >> 63 == 1 {
            execution.overwrite(&mut dirty, &mut **resident, address, length)?;
            execution.forget(address, length as u64);
        } else if bytes >> 62 & 1 == 1 {
            execution.release(&mut dirty, &mut **resident, address, length)?;
        } else {
            execution.materialize(&mut dirty, &mut **resident, address, length)?;
        }
        if bulk {
            // The copy or fill touches only this range, which holds no
            // record now: its pages stay open until the done gate.
            execution.open_span(address, length as u64, protect::BULK);
            return Ok(());
        }
        execution.settle(&mut dirty, &mut **resident)
    }));
    match result {
        Ok(Ok(())) => 0,
        Ok(Err(error)) => { std::eprintln!("resident host access: {error}"); u64::from(options.status_trapped) },
        Err(_) => u64::from(options.status_trapped),
    }
}

fn read_words(memory: *const u8, capacity: usize, at: u64, count: usize) -> Result<Vec<u64>, String> {
    let at = usize::try_from(at).map_err(|_| "argument array address exceeds host width")?;
    if at >= capacity { return Err("argument array lies outside guest memory".into()); }
    let count = count.min((capacity - at) / 8);
    Ok((0..count).map(|index| unsafe { memory.add(at + index * 8).cast::<u64>().read_unaligned() })
        .collect())
}

fn guest_slice<'a>(memory: *const u8, capacity: usize, address: i64, bytes: u64) -> Result<&'a [u8], String> {
    let start = usize::try_from(address).map_err(|_| "guest range starts below guest memory")?;
    let bytes = usize::try_from(bytes).map_err(|_| "guest range exceeds host width")?;
    if start.checked_add(bytes).is_none_or(|end| end > capacity) {
        return Err(format!("guest range {address:#x}+{bytes} leaves guest memory"));
    }
    Ok(unsafe { std::slice::from_raw_parts(memory.add(start), bytes) })
}

/// Guest address of one port of a call: the lead word's value plus the
/// port start.
fn port_address(words: &[u64], port: &polytime_fxb_compiler::hinted::PortPlan) -> i64 {
    words[port.words[0].0 as usize] as i64 + port.start
}

/// Observe one call of a bound callee before its CPU body runs: complete the
/// capture of the previous traced call, trace a call of a new bucket, and
/// capture the host bytes of a bucket that holds no complete capture yet.
fn observe(context: &CallContext, file: *mut u64, memory: *mut u8, capacity: usize) -> Result<(), String> {
    let execution = &context.execution;
    let mut observed = execution.observed.lock().map_err(|_| "observation lock")?;
    observed.active = true;
    let sequence = observed.calls;
    observed.calls += 1;
    if let Some(pending) = observed.pending.take() {
        let mut after = Vec::with_capacity(pending.ranges.len());
        for &(output, port, address, bytes) in &pending.ranges {
            after.push((output, port, guest_slice(memory, capacity, address as i64, bytes)?.to_vec()));
        }
        if let Some(bucket) = observed.callees.get_mut(&pending.callee)
            .and_then(|callee| callee.buckets.get_mut(&pending.key)) {
            bucket.capture.after = after;
            bucket.capture.complete = true;
        }
    }
    let words_at = unsafe { *file };
    let words = read_words(memory, capacity, words_at, polytime_fxb_compiler::hinted::MAX_WORDS)?;
    let Observed { callees, constants, named, .. } = &mut *observed;
    let callee = callees.entry(context.callee).or_default();
    if callee.failure.is_some() { return Ok(()); }
    // A call whose values under one known word set equal a traced call's
    // follows that call's control flow, and so its word set.
    let known = callee.masks.iter().map(|&mask| variant_key(&words, mask)).collect::<Vec<_>>();
    if known.iter().any(|key| callee.refused.contains_key(key)) { return Ok(()); }
    if let Some(bucket) = known.iter().filter_map(|key| callee.buckets.get(key))
        .find(|bucket| bucket.capture.complete) {
        note_constants(constants, named, &bucket.plan, &words, memory as u64, sequence);
        return Ok(());
    }
    let key = match known.iter().find(|key| callee.buckets.contains_key(*key)).cloned() {
        Some(key) => key,
        None => {
            let started = std::time::Instant::now();
            let traced = execution.tracer().and_then(|tracer| unsafe {
                tracer.trace(context.callee, words_at, &words, memory, capacity as u64) });
            let mut trace = match traced {
                Ok(trace) => trace,
                Err(reason) => {
                    std::eprintln!("Polytime trace of callee {}: {reason}; this bucket keeps its CPU body",
                        context.callee);
                    if known.is_empty() { callee.failure = Some(reason); }
                    else { for key in known { callee.refused.insert(key, reason.clone()); } }
                    return Ok(());
                }
            };
            // Guest addresses the call passes on unread leave the key.
            trace.inert = execution.tracer().and_then(|tracer| unsafe {
                tracer.inert_words(context.callee, words_at, &words, memory, capacity as u64, &trace) })
                .unwrap_or(0);
            let variant = (trace.values(), trace.addresses());
            if !callee.masks.contains(&variant) {
                if !callee.masks.is_empty() {
                    std::eprintln!("Polytime callee {} loads value words {:#x} with address words {:#x} beside \
                        {:x?}: its buckets keep one plan per variant", context.callee, variant.0, variant.1,
                        callee.masks);
                }
                callee.masks.push(variant);
            }
            let key = variant_key(&words, variant);
            let words = words[..trace.word_count()].to_vec();
            let files = file_backings(&words, &trace);
            let bucket = ObservedBucket { words, trace, files };
            let entry = execution.entries.get(&context.callee).copied().unwrap_or(0);
            let plan = match StagePlan::derive(context.callee, entry, core::slice::from_ref(&bucket))
                .and_then(|mut plans| plans.pop().ok_or_else(|| String::from("bucket plan"))) {
                Ok(plan) => plan,
                Err(reason) => {
                    std::eprintln!("Polytime bucket {key:?} of callee {}: {reason}", context.callee);
                    callee.refused.insert(key, reason);
                    return Ok(());
                }
            };
            std::eprintln!("Polytime traced callee {} bucket {key:?}: {} address words, {} value words, \
                inert words {:#x}, {} inputs, {} outputs, widths {:?}, {} steps in {:.2} s", context.callee,
                bucket.trace.buffers.len(), bucket.trace.values().count_ones(), bucket.trace.inert, plan.inputs.len(),
                plan.outputs.len(), bucket.trace.widths, bucket.trace.steps, started.elapsed().as_secs_f64());
            callee.buckets.insert(key.clone(), BucketObserved { bucket, plan,
                capture: Capture::default(), guest: memory as usize, sequence });
            key
        }
    };
    let bucket = callee.buckets.get_mut(&key).ok_or("observed bucket")?;
    note_constants(constants, named, &bucket.plan, &words, memory as u64, sequence);
    let words = read_words(memory, capacity, words_at, bucket.plan.word_count)?;
    let mut before = Vec::with_capacity(bucket.plan.inputs.len());
    for port in &bucket.plan.inputs {
        before.push(match port.kind {
            PortKind::Constant => None,
            _ => Some(guest_slice(memory, capacity, port_address(&words, port), port.bytes)?.to_vec()),
        });
    }
    let mut ranges = Vec::new();
    for (output, ports) in [(false, &bucket.plan.inputs), (true, &bucket.plan.outputs)] {
        for (index, port) in ports.iter().enumerate().filter(|(_, port)| port.observable) {
            ranges.push((output, index, port_address(&words, port) as u64, port.bytes));
        }
    }
    bucket.capture = Capture { before, after: Vec::new(), complete: false };
    bucket.guest = memory as usize;
    observed.pending = Some(Pending { callee: context.callee, key, ranges });
    Ok(())
}

/// Record the file-backed constants one warm-up call names that no earlier
/// call named, at their host addresses.
fn note_constants(constants: &mut Vec<(u64, u64, u64)>, named: &mut std::collections::BTreeSet<u64>,
    plan: &StagePlan, words: &[u64], memory: u64, sequence: u64)
{
    for port in plan.inputs.iter().filter(|port| port.kind == PortKind::Constant) {
        if port.words.iter().any(|&(word, _)| word as usize >= words.len()) { continue; }
        let address = memory.wrapping_add(port_address(words, port) as u64);
        if named.insert(address) { constants.push((address, port.bytes, sequence)); }
    }
}

/// File tensors or regions holding the bytes of each read-only address word.
fn file_backings(words: &[u64], trace: &polytime_fxb_compiler::hinted::CallTrace)
    -> BTreeMap<u32, FileBacking>
{
    static TENSORS: Mutex<BTreeMap<PathBuf, Option<Vec<FileTensor>>>> = Mutex::new(BTreeMap::new());
    let Ok(regions) = FILE_READS.lock().map(|reads| reads.regions.values().cloned().collect::<Vec<_>>())
        else { return BTreeMap::new() };
    let Ok(mut tensors) = TENSORS.lock() else { return BTreeMap::new() };
    for region in &regions {
        tensors.entry(region.path.clone())
            .or_insert_with(|| polytime_fxb_compiler::hinted::file_tensors(&region.path));
    }
    trace.buffers.iter().filter(|(_, buffer)| buffer.written.is_none()).filter_map(|(&word, buffer)|
        polytime_fxb_compiler::hinted::file_backing(&regions, &tensors, words[word as usize],
            buffer.lo, buffer.hi).map(|backing| (word, backing))).collect()
}

/// Compile, load, admit and serve the observed buckets.
fn deploy(execution: &Arc<Execution>) {
    let started = std::time::Instant::now();
    match deployment(execution) {
        Ok(()) => {
            let served = execution.deployed.get().and_then(|deployed| deployed.plans.read().ok()
                .map(|plans| plans.len())).unwrap_or(0);
            execution.phase.store(SERVING, Ordering::Release);
            std::eprintln!("Polytime NPU deployment serves {served} buckets after {:.1} s",
                started.elapsed().as_secs_f64());
        }
        Err(reason) => {
            execution.phase.store(CPU_ONLY, Ordering::Release);
            std::eprintln!("Polytime NPU deployment: {reason}; hinted calls keep their CPU bodies");
        }
    }
}

#[cfg(not(all(feature = "npu", target_os = "linux")))]
fn deployment(_execution: &Arc<Execution>) -> Result<(), String> {
    Err("resident NPU deployment requires Linux and the npu build feature".into())
}

#[cfg(all(feature = "npu", target_os = "linux"))]
fn deployment(execution: &Arc<Execution>) -> Result<(), String> {
    let snapshot = classes::snapshot(execution)?;
    let classes::Derived { stages, plans, shapes, runtime, references } = classes::derive(execution, &snapshot)?;
    if stages.is_empty() { return Err("warm-up traced no bucket".into()); }
    // Reference calls of the admission run on the CPU while the stages
    // compile and load.
    let referenced = {
        let execution = execution.clone();
        std::thread::Builder::new().name("polytime-npu-reference".into()).spawn(move || {
            admission::references(&execution, references)
        }).map_err(|error| format!("reference thread: {error}"))?
    };
    let compiled = std::time::Instant::now();
    let identity = polytime_fxb_compiler::hinted::gateway_identity("polytime-gateway");
    let prepared = cache::prepare_stages(&execution.bytes, &execution.output, &stages, &identity)?;
    if prepared.stages.len() != plans.len() {
        return Err(format!("{} stage plans compiled into {} EDF stages: {:?}", plans.len(),
            prepared.stages.len(), prepared.roots.iter().map(|root| &root.placement).collect::<Vec<_>>()));
    }
    std::eprintln!("Polytime NPU deployment compiled {} EDF stages for {} callees in {:.1} s",
        prepared.stages.len(), shapes.len(), compiled.elapsed().as_secs_f64());
    let loaded = std::time::Instant::now();
    let constants = execution.observed.lock().map(|observed| observed.constants.clone()).unwrap_or_default();
    let resident = load_resident(&prepared, &constants)?;
    std::eprintln!("Polytime NPU deployment loaded the EDFs on its own driver in {:.1} s",
        loaded.elapsed().as_secs_f64());
    let table = plans.iter().enumerate().map(|(ordinal, plan)|
        ((plan.callee, classes::entry_key(plan)), (ordinal, plan.clone()))).collect();
    let deployed = Deployed { prepared, plans: RwLock::new(table), shapes, runtime,
        resident: Mutex::new(resident) };
    if execution.deployed.set(deployed).is_err() { return Err("the deployment was already published".into()); }
    let captures = snapshot.into_iter().flat_map(|callee| {
        let owner = callee.callee;
        callee.observations.into_iter().map(move |observation| (owner, observation))
    }).collect::<Vec<_>>();
    let references = referenced.join().map_err(|_| String::from("reference thread panicked"))?;
    admission::admit(execution, captures, references)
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
pub(crate) enum Outcome { Executed, Declined(String) }

unsafe fn execute(context: &CallContext, file: *mut u64, memory: *mut u8,
    capacity: usize) -> Result<Outcome, String>
{
    unsafe { execute_with(context, file, memory, capacity, None, None) }
}

/// [`execute`] with the bytes and written range of every port given, inputs
/// then outputs, in place of the plan's, and with the runtime identity of
/// each file-backed constant input given where it names one.
unsafe fn execute_with(context: &CallContext, file: *mut u64, memory: *mut u8,
    capacity: usize, given: Option<&[(u64, Option<(u64, u64)>)]>, constants: Option<&[Option<u64>]>)
    -> Result<Outcome, String>
{
    let execution = &context.execution;
    let _busy = Busy::enter();
    let Some(deployed) = execution.deployed.get() else {
        return Ok(Outcome::Declined("the deployment serves no bucket yet".into()));
    };
    let Some(word_count) = deployed.shapes.get(&context.callee)
        .and_then(|variants| variants.iter().map(|&(_, count)| count).max()) else {
        return Ok(Outcome::Declined("the callee has no served bucket".into()));
    };
    if execution.lazy { execution.establish_guest_memory(memory, capacity)?; }
    let words_at = unsafe { *file };
    if execution.lazy {
        let mut dirty = execution.dirty.lock().map_err(|_| "resident output state requires an available lock")?;
        if !dirty.is_empty() {
            let mut resident = deployed.resident.lock().map_err(|_| "resident executor requires an available lock")?;
            execution.materialize(&mut dirty, &mut **resident, memory as u64 + words_at, word_count * 8)?;
        }
    }
    let words = read_words(memory, capacity, words_at, word_count)?;
    if words.len() != word_count { return Ok(Outcome::Declined("argument array is short".into())); }
    let Some((ordinal, plan)) = deployed.select(context.callee, &words)? else {
        return Ok(Outcome::Declined("source arguments match no compiled EDF bucket".into()));
    };
    let extents = match given {
        Some(given) => given.to_vec(),
        None => match plan.extents(&words) {
            Some(extents) => extents,
            None => return Ok(Outcome::Declined("the runtime word leaves an exact extent of its class".into())),
        },
    };
    if extents.len() != plan.inputs.len() + plan.outputs.len() {
        return Err("call extents name another port count".into());
    }
    // Address words of one port keep the offsets the bucket compiled.
    for port in plan.inputs.iter().chain(&plan.outputs) {
        let lead = words[port.words[0].0 as usize] as i64 - port.words[0].1 as i64;
        if port.words.iter().any(|&(word, offset)| words[word as usize] as i64 - offset as i64 != lead) {
            return Ok(Outcome::Declined("address words alias differently than the bucket".into()));
        }
    }
    let place = |(port, &(port_bytes, written)): (&polytime_fxb_compiler::hinted::PortPlan,
        &(u64, Option<(u64, u64)>))| -> Result<CallPort, String> {
        let address = port_address(&words, port);
        if port_bytes > port.capacity { return Err("call extent exceeds its port capacity".into()); }
        let bytes = usize::try_from(port_bytes).map_err(|_| "port bytes exceed host width")?;
        guest_slice(memory, capacity, address, port_bytes)?;
        let (residency, device_writable) = match port.kind {
            PortKind::Constant => (InputResidency::ReadOnly, false),
            PortKind::Input => (InputResidency::HostUpdated, false),
            PortKind::Mutable => (InputResidency::Mutable, true),
            PortKind::Output => (InputResidency::HostUpdated, false),
        };
        Ok(CallPort { address: memory as u64 + address as u64, identity: memory as u64 + address as u64, bytes,
            capacity: usize::try_from(port.capacity).map_err(|_| "port capacity exceeds host width")?,
            residency, device_writable, written })
    };
    let mut inputs = plan.inputs.iter().zip(&extents).map(place).collect::<Result<Vec<_>, _>>()?;
    for (port, identity) in inputs.iter_mut().zip(constants.unwrap_or_default()) {
        if let (InputResidency::ReadOnly, Some(identity)) = (port.residency, identity) { port.identity = *identity; }
    }
    let outputs = plan.outputs.iter().zip(&extents[plan.inputs.len()..]).map(place)
        .collect::<Result<Vec<_>, _>>()?;
    // A class stage reads its runtime word from its own port.
    let runtime_bytes = plan.runtime.as_ref().map(|runtime| words[runtime.word as usize].to_le_bytes());
    let stage = &deployed.prepared.stages[ordinal];
    let mut dirty = execution.dirty.lock().map_err(|_| "resident output state requires an available lock")?;
    let mut resident = deployed.resident.lock().map_err(|_| "resident executor requires an available lock")?;
    resident.place(ordinal, &inputs.iter().map(|port| (port.identity, port.bytes as u64,
        matches!(port.residency, InputResidency::ReadOnly))).collect::<Vec<_>>());
    let mut device_inputs = vec![false; inputs.len()];
    let mut unwritten = vec![false; inputs.len()];
    // The open sequence once this call's inputs are read: later openings
    // belong to its outputs.
    let mut opened_mark = 0;
    if execution.lazy {
        for (index, port) in inputs.iter().enumerate() {
            let (address, bytes) = (port.address, port.bytes);
            let end = address.saturating_add(bytes as u64);
            let intersects = dirty.iter().any(|held|
                address < held.address.saturating_add(held.bytes as u64) && held.address < end);
            if !intersects { continue; }
            // Rows an earlier call wrote into this mutable input stay in its
            // device allocation; the call reads them there.
            // An earlier call's output of the same tensor stays in the
            // allocation the latest generation names; the call reads it there
            // when that allocation keeps this input's layout.
            // A wider layout of the same tensor (a call crossing into a
            // wider class) takes those rows by one device copy.
            if port.device_writable && dirty.iter().filter(|held|
                    address < held.address.saturating_add(held.bytes as u64) && held.address < end)
                .all(|held| held.port_base == address)
                && (dirty.iter().filter(|held|
                    address < held.address.saturating_add(held.bytes as u64) && held.address < end)
                    .all(|held| !held.input || resident.input_layouts_agree(held.stage, held.port, ordinal, index))
                    && resident.can_reuse_mutable_input(ordinal, index, address)
                    || resident.relayout_mutable_input(ordinal, index, address)?) {
                // The held pieces now come back through this call's layout.
                for held in dirty.iter_mut().filter(|held|
                    address < held.address.saturating_add(held.bytes as u64) && held.address < end) {
                    *held = DirtyOutput { stage: ordinal, port: index, port_bytes: bytes.max(held.port_bytes),
                        input: true, ..*held };
                }
                device_inputs[index] = true;
                continue;
            }
            let same_output = dirty.iter().any(|held| held.address == address && held.bytes >= bytes);
            if !port.device_writable && same_output
                && resident.can_reuse_device_input(ordinal, index, address, bytes as u64) {
                if resident.output_shares_input_block(ordinal, index) {
                    execution.materialize(&mut dirty, &mut **resident, address, bytes)?;
                }
                device_inputs[index] = true;
            } else {
                execution.materialize(&mut dirty, &mut **resident, address, bytes)?;
            }
        }
        // A host-held input whose pages stayed closed or sealed since its
        // previous call holds the bytes that call read; its device copy
        // stands. The runtime and the driver read every other host-held
        // input in place: its inner pages hold no record now, and a
        // neighbor's record may close its first or last page.
        // Every input is judged before the runtime opens any page: inputs of
        // one page share it.
        for (index, port) in inputs.iter().enumerate().filter(|&(index, _)| !device_inputs[index]) {
            unwritten[index] = match port.residency {
                InputResidency::ReadOnly => execution.unwritten(port.address, port.bytes as u64),
                InputResidency::HostUpdated => execution.unwritten(port.address, port.bytes as u64)
                    && resident.input_current(ordinal, index, port.address, port.bytes as u64),
                _ => false,
            };
        }
        for (index, port) in inputs.iter().enumerate().filter(|&(index, _)| !device_inputs[index] && !unwritten[index]) {
            if execution.open_edges(port.address, port.bytes as u64) && protect::tracing()
                && protect::SITES[protect::EDGE].load(Ordering::Relaxed) < 200 {
                let watched = execution.watched.lock().ok().and_then(|watched| watched.get(&port.address).copied());
                std::eprintln!("Polytime input edge opens: stage {ordinal} port {index} {:?} at {:#x} + {} watched {:?} \
                    current {}", port.residency as u8, port.address, port.bytes,
                    watched.map(|entry| (entry.bytes, entry.seq, entry.epoch)),
                    resident.input_current(ordinal, index, port.address, port.bytes as u64));
            }
        }
        opened_mark = execution.open_mark();
        for output in &outputs {
            let (address, end) = (output.address, output.address + output.bytes as u64);
            // Held outputs keep their own tensor allocations; only bytes this
            // output overlaps in part come back first.
            let preserved = dirty.iter().copied().filter(|held| {
                let held_end = held.address.saturating_add(held.bytes as u64);
                address < held_end && held.address < end && !(address <= held.address && held_end <= end)
            }).collect::<Vec<_>>();
            for held in preserved {
                execution.materialize(&mut dirty, &mut **resident, held.address, held.bytes)?;
            }
        }
    }
    let mut changed = BTreeMap::new();
    for (index, port) in inputs.iter().enumerate().filter(|(_, port)| port.device_writable) {
        let (start, end) = port.written.unwrap_or((0, port.bytes as u64));
        changed.insert(index, vec![(start, end.saturating_sub(start))]);
    }
    let host = |port: &CallPort| unsafe { std::slice::from_raw_parts(port.address as *const u8, port.bytes) };
    let mut scratch = execution.scratch.lock().map_err(|_| "resident scratch requires an available lock")?;
    let (mutables, output_storage) = scratch.entry(ordinal).or_default();
    mutables.resize_with(inputs.len(), Vec::new);
    output_storage.resize_with(outputs.len(), Vec::new);
    for ((storage, port), &device) in mutables.iter_mut().zip(&inputs).zip(&device_inputs)
        .filter(|((_, port), _)| port.device_writable) {
        storage.clear();
        // A device-resident mutable input keeps its rows in its device
        // allocation; its host bytes stay unread.
        if !device { storage.extend_from_slice(host(port)); }
    }
    for (storage, port) in output_storage.iter_mut().zip(&outputs) { storage.resize(port.bytes, 0); }
    let mut input_spans = inputs.iter().zip(&device_inputs).zip(&unwritten).map(|((port, &device), &unwritten)| InputTensor {
        identity: port.identity, bytes: host(port),
        residency: if device && port.device_writable { InputResidency::DeviceResidentMutable }
            else if device { InputResidency::DeviceResident } else { port.residency },
        zero_padded_prefix: port.bytes < port.capacity, unwritten,
    }).collect::<Vec<_>>();
    if let Some(bytes) = &runtime_bytes {
        input_spans.push(InputTensor { identity: classes::runtime_identity(ordinal), bytes,
            residency: InputResidency::HostUpdated, zero_padded_prefix: false, unwritten: false });
    }
    let mut output_spans = outputs.iter().zip(output_storage.iter_mut()).enumerate()
        .map(|(ordinal, (port, bytes))| OutputTensor { ordinal, identity: port.address,
            bytes: &mut bytes[..port.bytes] }).collect::<Vec<_>>();
    let mut mutable_spans = inputs.iter().zip(mutables.iter_mut()).enumerate()
        .filter(|(_, (port, _))| port.device_writable)
        .map(|(index, (_, bytes))| (index, bytes.as_mut_slice())).collect::<Vec<_>>();
    let mut deferred = vec![false; outputs.len()];
    let mut deferred_inputs = vec![false; inputs.len()];
    let heap_end = (memory as u64).saturating_add(execution.heap_end);
    if execution.lazy {
        for (index, port) in outputs.iter().enumerate() {
            let stop = port.address + port.bytes as u64;
            let alias = inputs.iter().chain(outputs.iter().enumerate().filter(|(other, _)| *other != index)
                .map(|(_, other)| other)).any(|other|
                    port.address < other.address + other.bytes as u64 && other.address < stop);
            deferred[index] = stage.guarded_outputs.get(index).copied().unwrap_or(false)
                && stop <= heap_end && !alias && resident.can_defer_output(ordinal, index);
        }
        let invoked = protect::tracing().then(std::time::Instant::now);
        resident.invoke(ordinal, &input_spans, &mut output_spans)?;
        if let Some(invoked) = invoked {
            protect::INVOKE_NANOS.fetch_add(invoked.elapsed().as_nanos() as u64, Ordering::Relaxed);
        }
        for (index, output) in output_spans.iter().enumerate() {
            deferred[index] &= resident.holds_output(ordinal, index, output.identity);
        }
        // Rows a call writes into a mutable input stay in its device
        // allocation until the guest reads them or another layout needs them.
        for (index, port) in inputs.iter().enumerate().filter(|(_, port)| port.device_writable) {
            deferred_inputs[index] = port.address.saturating_add(port.bytes as u64) <= heap_end
                && resident.can_reuse_mutable_input(ordinal, index, port.address);
            if device_inputs[index] && !deferred_inputs[index] {
                return Err("device-resident mutable input requires its device allocation".into());
            }
        }
        mutable_spans.retain(|(index, _)| !deferred_inputs[*index]);
        let mut eager_spans = output_spans.iter_mut().enumerate()
            .filter(|(index, _)| !deferred[*index])
            .map(|(_, output)| OutputTensor { ordinal: output.ordinal, identity: output.identity,
                bytes: &mut *output.bytes }).collect::<Vec<_>>();
        if !eager_spans.is_empty() || !mutable_spans.is_empty() {
            resident.download_result_spans(ordinal, &mut eager_spans, &mut mutable_spans, &changed)?;
        }
        drop(eager_spans);
        for port in &outputs {
            let (address, stop) = (port.address, port.address + port.bytes as u64);
            let mut held = 0;
            while held < dirty.len() {
                let previous = dirty[held];
                let previous_stop = previous.address.saturating_add(previous.bytes as u64);
                if address <= previous.address && previous_stop <= stop {
                    execution.change_pages(previous, false);
                    dirty.swap_remove(held);
                } else { held += 1; }
            }
        }
        for (index, port) in outputs.iter().enumerate().filter(|(index, _)| deferred[*index]) {
            let output = DirtyOutput { stage: ordinal, port: index, port_base: port.address,
                port_bytes: port.bytes, row_bytes: GUEST_READ_SPAN, address: port.address, bytes: port.bytes,
                input: false };
            execution.change_pages(output, true);
            dirty.push(output);
        }
        for (index, port) in inputs.iter().enumerate().filter(|(index, _)| deferred_inputs[*index]) {
            for &(start, length) in changed.get(&index).into_iter().flatten() {
                let end = (start + length).min(port.bytes as u64);
                if start >= end { continue; }
                let (address, stop) = (port.address + start, port.address + end);
                let mut held = 0;
                while held < dirty.len() {
                    let previous = dirty[held];
                    let previous_stop = previous.address.saturating_add(previous.bytes as u64);
                    if address <= previous.address && previous_stop <= stop {
                        execution.change_pages(previous, false);
                        dirty.swap_remove(held);
                    } else { held += 1; }
                }
                let mut rows = DirtyOutput { stage: ordinal, port: index, port_base: port.address,
                    port_bytes: port.bytes, row_bytes: GUEST_READ_SPAN, address, bytes: (end - start) as usize,
                    input: true };
                // Pieces of one tensor this layout holds join into one record.
                while let Some(position) = dirty.iter().position(|held| held.input
                    && (held.port_base, held.stage, held.port) == (rows.port_base, rows.stage, rows.port)
                    && held.address <= rows.address.saturating_add(rows.bytes as u64)
                    && rows.address <= held.address.saturating_add(held.bytes as u64)) {
                    let held = dirty.swap_remove(position);
                    execution.change_pages(held, false);
                    let begin = held.address.min(rows.address);
                    let stop = held.address.saturating_add(held.bytes as u64)
                        .max(rows.address.saturating_add(rows.bytes as u64));
                    rows = DirtyOutput { address: begin, bytes: (stop - begin) as usize,
                        port_bytes: rows.port_bytes.max(held.port_bytes), ..rows };
                }
                execution.change_pages(rows, true);
                dirty.push(rows);
            }
        }
        for (port, _) in inputs.iter().zip(&unwritten).filter(|(port, unwritten)|
            !**unwritten && matches!(port.residency, InputResidency::ReadOnly)) {
            execution.seal(port.address, port.bytes as u64);
        }
        // Pages a host operation of this work still accesses hold no record.
        let shared = execution.host_ranges.lock().map(|ranges| ranges.clone()).unwrap_or_default();
        for (start, end) in shared {
            if dirty.iter().any(|held| held.address < end && start < held.address.saturating_add(held.bytes as u64)) {
                execution.materialize(&mut dirty, &mut **resident, start, (end - start) as usize)?;
            }
        }
    } else {
        resident.invoke_and_download(ordinal, &input_spans, &mut output_spans, &mut mutable_spans, &changed)?;
    }
    drop(input_spans);
    drop(output_spans);
    drop(mutable_spans);
    for ((port, bytes), &deferred) in inputs.iter().zip(mutables.iter()).zip(&deferred_inputs) {
        if port.device_writable && !deferred {
            if execution.lazy {
                execution.open_span(port.address, port.bytes as u64, protect::COPY_BACK);
                execution.forget(port.address, port.bytes as u64);
            }
            unsafe { std::slice::from_raw_parts_mut(port.address as *mut u8, port.bytes) }
                .copy_from_slice(bytes);
        }
    }
    for ((port, bytes), &deferred) in outputs.iter().zip(output_storage.iter()).zip(&deferred) {
        if deferred { continue; }
        if execution.lazy {
                execution.open_span(port.address, port.bytes as u64, protect::COPY_BACK);
                execution.forget(port.address, port.bytes as u64);
            }
        unsafe { std::slice::from_raw_parts_mut(port.address as *mut u8, port.bytes) }
            .copy_from_slice(&bytes[..port.bytes]);
    }
    // Pages holding this call's device bytes close; pages it left open.
    if execution.lazy {
        execution.settle(&mut dirty, &mut **resident)?;
        execution.calls.fetch_add(1, Ordering::Relaxed);
        // Host-held inputs stay watched from the point this call read them;
        // a page this call opened for its outputs ends the watch.
        for (index, port) in inputs.iter().enumerate().filter(|&(index, port)| !device_inputs[index]
            && matches!(port.residency, InputResidency::ReadOnly | InputResidency::HostUpdated)) {
            if !unwritten[index] || (port.bytes as u64) <= WATCH_RENEW_BYTES {
                execution.watch(port.address, port.bytes as u64, opened_mark);
            }
        }
    }
    unsafe { *file = 0; }
    Ok(Outcome::Executed)
}

/// Calls the runtime declined to their source bodies.
static DECLINED: AtomicU64 = AtomicU64::new(0);

unsafe extern "C" fn resident_call(file: *mut u64, memory: *mut u8, context: *const CallContext) -> u64 {
    let options = crate::global::machine_options();
    let Some(capacity) = crate::global::guest_memory_bytes() else { return u64::from(options.status_trapped); };
    if file.is_null() || memory.is_null() || context.is_null() { return u64::from(options.status_trapped); }
    let context = unsafe { &*context };
    let phase = context.execution.phase.load(Ordering::Acquire);
    if phase != SERVING {
        if phase == OBSERVING {
            let observed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(||
                observe(context, file, memory, capacity)));
            match observed {
                Ok(Err(error)) => std::eprintln!("Polytime observation of callee {}: {error}", context.callee),
                Err(_) => std::eprintln!("Polytime observation of callee {} panicked", context.callee),
                Ok(Ok(())) => {}
            }
        }
        return polytime_machine_host::library::OFFLOAD_DECLINED;
    }
    let started = protect::tracing().then(std::time::Instant::now);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        let outcome = execute(context, file, memory, capacity);
        context.execution.reclose().and(outcome)
    }));
    if let Some(started) = started {
        protect::CALL_NANOS.fetch_add(started.elapsed().as_nanos() as u64, Ordering::Relaxed);
    }
    match result {
        Ok(Ok(Outcome::Executed)) => u64::from(options.status_returned),
        Ok(Ok(Outcome::Declined(reason))) => {
            let declined = DECLINED.fetch_add(1, Ordering::Relaxed);
            if declined.is_power_of_two() || declined == 0 {
                std::eprintln!("Polytime resident call runs its source body ({} declined): {reason}",
                    declined + 1);
            }
            polytime_machine_host::library::OFFLOAD_DECLINED
        }
        Ok(Err(error)) => {
            std::eprintln!("Polytime resident call: {error}");
            u64::from(options.status_trapped)
        }
        Err(_) => u64::from(options.status_trapped),
    }
}
