//! Module-owned compilation, resident calls and portable tensor arguments.

use alloc::{borrow::Cow, boxed::Box, format, string::{String, ToString}, vec, vec::Vec};
use std::{collections::BTreeMap, path::Path,
    sync::{Arc, Mutex, atomic::{AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering}}};
use polytime_fxb_compiler::{compile::{OffloadPlacement, PreparedOffloads, PreparedStage},
    hinted::{CallContract, PortFill, PortResidency}};
use polytime_machine_npu::model_binary::JsonValue;

use crate::object::OffloadBinding;

#[cfg(all(feature = "npu", target_os = "linux"))]
mod admission;
mod cache;

/// Runtime contract of one compiled entry, derived with its EDFs.
pub(crate) type CallAbi = CallContract;

/// Compile the NPU-hinted calls of one image from the deployment the image
/// derives, and answer the runtime contract of each compiled entry. No
/// hinted call answers nothing.
pub(crate) fn prepare(bytes: &[u8], output: &Path)
    -> Result<Option<(PreparedOffloads, BTreeMap<String, CallAbi>)>, String>
{
    if !polytime_fxb_compiler::hinted::carries_npu_hint(bytes)? { return Ok(None); }
    let started = std::time::Instant::now();
    let (prepared, deployment) = cache::prepare_hinted(bytes, output)?;
    std::eprintln!("Polytime offload derived {} roles from {} and {} EDF stages in {:.1} s; \
        {} call sites keep their source bodies by contract", deployment.roles.len(),
        deployment.model_directory.display(), prepared.stages.len(), started.elapsed().as_secs_f64(),
        deployment.refused.len());
    for (call, words) in &deployment.confirmed {
        std::eprintln!("Polytime call {}:{} -> {} stores {words} contract words", call.caller_record,
            call.call_pc, call.callee_record);
    }
    for (call, reason) in &deployment.refused {
        std::eprintln!("Polytime call {}:{} -> {}: {reason}", call.caller_record, call.call_pc,
            call.callee_record);
    }
    let calls = prepared.stages.iter().filter_map(|stage| deployment.contracts.get(&stage.root_record)
        .map(|contract| (stage.entry.clone(), contract.clone()))).collect();
    Ok(Some((prepared, calls)))
}

#[cfg(not(all(feature = "npu", target_os = "linux")))]
pub(crate) fn open(bytes: &[u8], _output: &Path, _lazy: bool)
    -> Result<Option<OffloadModule>, String> {
    if !polytime_fxb_compiler::hinted::carries_npu_hint(bytes)? { return Ok(None); }
    Err("resident NPU deployment requires Linux and the npu build feature".into())
}

#[cfg(all(feature = "npu", target_os = "linux"))]
pub(crate) fn open(bytes: &[u8], output: &Path, lazy: bool)
    -> Result<Option<OffloadModule>, String> {
    use polytime_machine_npu::runtime::{edf::FxbArchive, resident::ResidentProgram};
    let Some((prepared, calls)) = prepare(bytes, output)? else { return Ok(None) };
    if prepared.stages.is_empty() {
        return Err(format!("NPU callable preparation: {:?}", prepared.roots));
    }
    let bootstrap = polytime_machine_npu::runtime::pe_bootstrap::emit_image()?;
    let archive = FxbArchive::open(&prepared.output)?;
    let members = prepared.stages.iter().map(|stage| stage.edf_path.clone()).collect::<Vec<_>>();
    let mut sessions = claim_sessions(&archive, &members)?;
    if sessions.len() > 1 {
        let ids = sessions.iter().enumerate().map(|(ordinal, session)| (ordinal as u32, session.config().chip))
            .collect::<Vec<_>>();
        let ats = false;
        for (ordinal, session) in sessions.iter_mut().enumerate() {
            let mut peers = ids.iter().filter(|(index, _)| *index != ordinal as u32)
                .map(|&(file_id, npu_id)| polytime_machine_npu::runtime::driver::PeerDescriptor {
                    file_id, npu_id, dram_addr: 0, dram_size: 0,
                }).collect::<Vec<_>>();
            session.set_peer_group(ordinal as u32, ats, &mut peers)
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
    let resident = ResidentProgram::load(archive, &members, sessions)?;
    let mut module = OffloadModule::new(prepared, calls, Box::new(resident), lazy)?;
    admission::admit(&mut module, bytes)?;
    Ok((!module.bindings.is_empty()).then_some(module))
}

/// Claim free RNGD functions for the compiled EDF placement and open one
/// session per function. The smallest EDF member supplies the chip count and
/// PE clusters per chip that every stage shares.
#[cfg(all(feature = "npu", target_os = "linux"))]
fn claim_sessions(archive: &polytime_machine_npu::runtime::edf::FxbArchive, members: &[String])
    -> Result<Vec<polytime_machine_npu::runtime::RngdSession>, String> {
    use polytime_machine_npu::runtime::{ClaimRequest, DeviceClaim, DriverConfig};
    let smallest = members.iter().min_by_key(|member| archive.member(member).map_or(u64::MAX, |span| span.length))
        .ok_or("NPU placement requires an EDF stage")?;
    let program = archive.read_stage(smallest)?;
    let claim = DeviceClaim::acquire(ClaimRequest { chips: program.chip_count,
        clusters_per_chip: program.clusters_per_chip }).map_err(|error| format!("device claim: {error}"))?;
    let template = DriverConfig { cache_programs: true, ..DriverConfig::default() };
    let mut sessions = claim.open_sessions(&template).map_err(|error| format!("device open: {error}"))?;
    for session in &mut sessions {
        session.configure_window().map_err(|error| format!("device window: {error}"))?;
    }
    Ok(sessions)
}

#[cfg(all(feature = "npu", target_os = "linux"))]
impl ResidentExecution for polytime_machine_npu::runtime::resident::ResidentProgram {
    fn invoke_and_download(&mut self, stage: usize, inputs: &[InputTensor<'_>],
        outputs: &mut [OutputTensor<'_>], targets: &mut [(usize, &mut [u8])],
        ranges: &BTreeMap<usize, Vec<(u64, u64)>>) -> Result<(), String>
    {
        use polytime_machine_npu::runtime::resident::{InputPort, OutputPort, InputResidency as Residency};
        let inputs = inputs.iter().enumerate().map(|(ordinal, input)| InputPort {
            ordinal, identity: input.identity, bytes: input.bytes,
            zero_padded_prefix: input.zero_padded_prefix,
            residency: match input.residency { InputResidency::HostUpdated => Residency::HostUpdated,
                InputResidency::ReadOnly => Residency::ReadOnly, InputResidency::Mutable => Residency::Mutable,
                InputResidency::DeviceResident => Residency::DeviceResident,
                InputResidency::DeviceResidentMutable => Residency::DeviceResidentMutable },
        }).collect::<Vec<_>>();
        let mut outputs = outputs.iter_mut().map(|output| OutputPort {
            ordinal: output.ordinal, identity: output.identity, bytes: &mut *output.bytes,
        }).collect::<Vec<_>>();
        self.execute_and_download(stage, &inputs, &mut outputs, targets, ranges)
    }

    fn invoke(&mut self, stage: usize, inputs: &[InputTensor<'_>], outputs: &mut [OutputTensor<'_>])
        -> Result<(), String>
    {
        use polytime_machine_npu::runtime::resident::{InputPort, OutputPort, InputResidency as Residency};
        let inputs = inputs.iter().enumerate().map(|(ordinal, input)| InputPort {
            ordinal, identity: input.identity, bytes: input.bytes,
            zero_padded_prefix: input.zero_padded_prefix,
            residency: match input.residency { InputResidency::HostUpdated => Residency::HostUpdated,
                InputResidency::ReadOnly => Residency::ReadOnly, InputResidency::Mutable => Residency::Mutable,
                InputResidency::DeviceResident => Residency::DeviceResident,
                InputResidency::DeviceResidentMutable => Residency::DeviceResidentMutable },
        }).collect::<Vec<_>>();
        let mut outputs = outputs.iter_mut().map(|output| OutputPort {
            ordinal: output.ordinal, identity: output.identity, bytes: &mut *output.bytes,
        }).collect::<Vec<_>>();
        self.execute(stage, &inputs, &mut outputs)
    }

    fn download_results(&mut self, stage: usize, outputs: &mut [OutputTensor<'_>],
        targets: &mut [(usize, &mut [u8])]) -> Result<(), String>
    {
        use polytime_machine_npu::runtime::resident::OutputPort;
        let mut outputs = outputs.iter_mut().map(|output| OutputPort {
            ordinal: output.ordinal, identity: output.identity, bytes: &mut *output.bytes,
        }).collect::<Vec<_>>();
        self.download_results(stage, &mut outputs, targets)
    }

    fn download_result_spans(&mut self, stage: usize, outputs: &mut [OutputTensor<'_>],
        targets: &mut [(usize, &mut [u8])], ranges: &BTreeMap<usize, Vec<(u64, u64)>>)
        -> Result<(), String>
    {
        use polytime_machine_npu::runtime::resident::OutputPort;
        let mut outputs = outputs.iter_mut().map(|output| OutputPort {
            ordinal: output.ordinal, identity: output.identity, bytes: &mut *output.bytes,
        }).collect::<Vec<_>>();
        self.download_result_spans(stage, &mut outputs, targets, ranges)
    }

    fn download_output_range(&mut self, stage: usize, output: &mut OutputTensor<'_>,
        offset: u64, length: u64) -> Result<(), String>
    {
        use polytime_machine_npu::runtime::resident::OutputPort;
        let mut output = OutputPort {
            ordinal: output.ordinal, identity: output.identity, bytes: &mut *output.bytes,
        };
        self.download_output_range(stage, &mut output, offset, length)
    }

    fn can_reuse_device_input(&self, stage: usize, port: usize, identity: u64,
        active_bytes: u64) -> bool
    {
        self.can_reuse_device_input(stage, port, identity, active_bytes)
    }

    fn can_defer_output(&self, stage: usize, port: usize) -> bool {
        self.can_defer_output(stage, port)
    }

    fn can_reuse_mutable_input(&self, stage: usize, port: usize, identity: u64) -> bool {
        self.can_reuse_mutable_input(stage, port, identity)
    }

    fn invalidate(&mut self, identity: u64) {
        polytime_machine_npu::runtime::resident::ResidentProgram::invalidate(self, identity)
    }

    fn input_layouts_agree(&self, stage: usize, port: usize, other_stage: usize,
        other_port: usize) -> bool
    {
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

    fn release(&mut self, released: &dyn Fn(u64) -> bool) {
        polytime_machine_npu::runtime::resident::ResidentProgram::release(self, released)
    }
}

pub(crate) struct InputTensor<'a> {
    pub identity: u64,
    pub bytes: &'a [u8],
    pub residency: InputResidency,
    pub zero_padded_prefix: bool,
}

#[derive(Copy, Clone)]
pub(crate) enum InputResidency { HostUpdated, ReadOnly, Mutable, DeviceResident, DeviceResidentMutable }

pub(crate) struct OutputTensor<'a> {
    pub ordinal: usize,
    pub identity: u64,
    pub bytes: &'a mut [u8],
}

pub(crate) trait ResidentExecution: Send {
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
    /// Drop the host records of the tensor identities `released` selects.
    fn release(&mut self, _released: &dyn Fn(u64) -> bool) {}
}

struct Execution {
    prepared: PreparedOffloads,
    calls: BTreeMap<String, CallAbi>,
    resident: Mutex<Box<dyn ResidentExecution>>,
    scratch: Mutex<BTreeMap<usize, CallScratch>>,
    dirty: Mutex<Vec<DirtyOutput>>,
    guest_base: AtomicU64,
    guest_bytes: AtomicUsize,
    page_counts: Mutex<PageMaps>,
    page_pointer: AtomicPtr<AtomicU32>,
    page_count: AtomicUsize,
    /// Guest offset where the heap ends and the stack window begins: device
    /// bytes below it reach the guest through the host access gate only.
    heap_end: u64,
    lazy: bool,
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

#[derive(Default)]
struct PageMaps {
    active: Option<Box<[AtomicU32]>>,
    retired: Vec<Box<[AtomicU32]>>,
}

impl Execution {
    fn establish_guest_memory(&self, memory: *mut u8, capacity: usize) -> Result<(), String> {
        if self.guest_base.load(Ordering::Acquire) == memory as u64
            && self.guest_bytes.load(Ordering::Acquire) == capacity { return Ok(()); }
        let mut pages = self.page_counts.lock().map_err(|_| "resident pages require an available lock")?;
        if self.guest_base.load(Ordering::Acquire) == memory as u64
            && self.guest_bytes.load(Ordering::Acquire) == capacity { return Ok(()); }
        let mut dirty = self.dirty.lock().map_err(|_| "resident output state requires an available lock")?;
        if !dirty.is_empty() {
            let mut resident = self.resident.lock().map_err(|_| "resident executor requires an available lock")?;
            self.materialize(&mut dirty, &mut **resident, 0, usize::MAX)?;
        }
        let count = capacity.checked_add(4095).ok_or("guest page count")? / 4096;
        if pages.active.as_ref().is_none_or(|active| active.len() < count) {
            if let Some(active) = pages.active.take() { pages.retired.push(active); }
            pages.active = Some((0..count).map(|_| AtomicU32::new(0)).collect::<Vec<_>>()
                .into_boxed_slice());
        }
        let pointer = pages.active.as_ref().ok_or("resident page map")?.as_ptr().cast_mut();
        self.guest_bytes.store(capacity, Ordering::Release);
        self.page_count.store(count, Ordering::Release);
        self.page_pointer.store(pointer, Ordering::Release);
        self.guest_base.store(memory as u64, Ordering::Release);
        Ok(())
    }

    fn change_pages(&self, output: DirtyOutput, add: bool) {
        let base = self.guest_base.load(Ordering::Acquire);
        let size = self.guest_bytes.load(Ordering::Acquire) as u64;
        let Some(start) = output.address.checked_sub(base) else { return; };
        let Some(end) = start.checked_add(output.bytes as u64) else { return; };
        if end > size || start == end { return; }
        let pointer = self.page_pointer.load(Ordering::Acquire);
        if pointer.is_null() { return; }
        for page in (start / 4096)..((end - 1) / 4096 + 1) {
            let count = unsafe { &*pointer.add(page as usize) };
            if add { count.fetch_add(1, Ordering::Release); }
            else { count.fetch_sub(1, Ordering::Release); }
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

    fn materialize(&self, dirty: &mut Vec<DirtyOutput>, resident: &mut dyn ResidentExecution,
        address: u64, bytes: usize) -> Result<(), String>
    {
        if bytes == 0 { return Ok(()); }
        let end = address.saturating_add(bytes as u64);
        let mut index = 0;
        while index < dirty.len() {
            let output = dirty[index];
            let stop = output.address.saturating_add(output.bytes as u64);
            if bytes != usize::MAX && (address >= stop || output.address >= end) {
                index += 1;
                continue;
            }
            let mut begin = if bytes == usize::MAX { output.address } else { address.max(output.address) };
            let mut finish = if bytes == usize::MAX { stop } else { end.min(stop) };
            if bytes != usize::MAX {
                let row = output.row_bytes as u64;
                let relative = begin.checked_sub(output.port_base).ok_or("resident row start")?;
                begin = output.port_base + (relative / row) * row;
                let relative = finish.checked_sub(output.port_base).ok_or("resident row end")?;
                let remainder = relative % row;
                if remainder != 0 { finish = finish.checked_add(row - remainder)
                    .ok_or("resident row extent")?; }
                begin = begin.max(output.address);
                finish = finish.min(stop);
            }
            let offset = begin.checked_sub(output.port_base).ok_or("resident output offset")?;
            let length = finish.checked_sub(begin).ok_or("resident output extent")?;
            let host = unsafe { std::slice::from_raw_parts_mut(output.port_base as *mut u8,
                output.port_bytes) };
            if output.input {
                resident.download_input_range(output.stage, output.port, output.port_base, host,
                    offset, length)?;
            } else {
                let mut span = OutputTensor { ordinal: output.port,
                    identity: output.port_base, bytes: host };
                resident.download_output_range(output.stage, &mut span, offset, length)?;
            }
            self.change_pages(output, false);
            dirty.swap_remove(index);
            if output.address < begin {
                let left = DirtyOutput { address: output.address,
                    bytes: (begin - output.address) as usize, ..output };
                self.change_pages(left, true);
                dirty.push(left);
            }
            if finish < stop {
                let right = DirtyOutput { address: finish,
                    bytes: (stop - finish) as usize, ..output };
                self.change_pages(right, true);
                dirty.push(right);
            }
        }
        Ok(())
    }
}

unsafe extern "C" fn resident_host_access(context: *const CallContext,
    address: u64, bytes: u64) -> u64
{
    let options = crate::global::machine_options();
    if context.is_null() { return u64::from(options.status_trapped); }
    let execution = unsafe { &(*context).execution };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut dirty = execution.dirty.lock().map_err(|_| "resident output state requires an available lock")?;
        if dirty.is_empty() { return Ok::<(), String>(()); }
        let mut resident = execution.resident.lock().map_err(|_| "resident executor requires an available lock")?;
        // Bit 63 marks a range the guest writes in full before reading it;
        // u64::MAX names the whole guest memory.
        if bytes != u64::MAX && bytes >> 63 == 1 {
            let length = usize::try_from(bytes & !(1 << 63)).unwrap_or(usize::MAX);
            return execution.overwrite(&mut dirty, &mut **resident, address, length);
        }
        execution.materialize(&mut dirty, &mut **resident, address,
            usize::try_from(bytes).unwrap_or(usize::MAX))
    }));
    match result {
        Ok(Ok(())) => 0,
        Ok(Err(error)) => { std::eprintln!("resident host access: {error}"); u64::from(options.status_trapped) },
        Err(_) => u64::from(options.status_trapped),
    }
}

#[derive(Default)]
struct CallScratch {
    inputs: Vec<Vec<u8>>,
    outputs: Vec<Vec<u8>>,
    mutables: Vec<Vec<u8>>,
}

struct CallContext {
    execution: Arc<Execution>,
    stages: Vec<usize>,
    word_count: usize,
    pointer_words: Vec<usize>,
    plans: Mutex<BTreeMap<Vec<u64>, Arc<CallPlan>>>,
}

struct CallPlan {
    ordinal: usize,
    inputs: Vec<Port>,
    outputs: Vec<Port>,
}

pub(crate) struct OffloadModule {
    contexts: Vec<Box<CallContext>>,
    bindings: Vec<OffloadBinding>,
}

impl OffloadModule {
    pub fn new(prepared: PreparedOffloads, calls: BTreeMap<String, CallAbi>,
        resident: Box<dyn ResidentExecution>, lazy: bool) -> Result<Self, String>
    {
        // The linker grows the heap up to the stack base of the image's
        // pointer width; an image without a stack window ends at its
        // declared memory.
        let heap_end = polytime_core::geometry::stack_base_for(prepared.image.pointer_width())
            .unwrap_or_else(|| prepared.image.memory_bytes());
        let execution = Arc::new(Execution { prepared, calls, resident: Mutex::new(resident),
            scratch: Mutex::new(BTreeMap::new()), dirty: Mutex::new(Vec::new()),
            guest_base: AtomicU64::new(0), guest_bytes: AtomicUsize::new(0),
            page_counts: Mutex::new(PageMaps::default()), page_pointer: AtomicPtr::new(core::ptr::null_mut()),
            page_count: AtomicUsize::new(0), heap_end, lazy });
        let mut contexts = Vec::new();
        let mut bindings = Vec::new();
        for call in &execution.prepared.calls {
            match &call.placement {
                OffloadPlacement::Ready { stage_ordinals } => {
                    let first = stage_ordinals.first().and_then(|&ordinal|
                        execution.prepared.stages.get(ordinal)).ok_or("resident callable stages")?;
                    let arguments = array(&first.arguments)?;
                    let abi = execution.calls.get(&first.entry)
                        .ok_or_else(|| format!("resident callable {} requires its call contract", first.entry))?;
                    let word_count = abi.word_count.max(arguments.len());
                    let pointer_words = abi.pointer_words.iter().copied().collect();
                    let context = Box::new(CallContext {
                        execution: execution.clone(), stages: stage_ordinals.clone(),
                        word_count, pointer_words, plans: Mutex::new(BTreeMap::new()),
                    });
                    bindings.push(OffloadBinding {
                        caller_record: call.call.caller_record,
                        call_pc: call.call.call_pc,
                        callee_record: call.call.callee_record,
                        entry: resident_call as *const () as usize as u64,
                        context: (&*context as *const CallContext) as usize as u64,
                        host_access_entry: if execution.lazy {
                            resident_host_access as *const () as usize as u64
                        } else { 0 },
                        host_access_pages: &execution.page_pointer as *const AtomicPtr<AtomicU32> as u64,
                        host_access_base: &execution.guest_base as *const AtomicU64 as u64,
                        host_access_page_count: &execution.page_count as *const AtomicUsize as u64,
                    });
                    contexts.push(context);
                }
                OffloadPlacement::Deferred { reasons } => {
                    std::eprintln!("Polytime call {}:{} -> {} uses its source body: {reasons:?}",
                        call.call.caller_record, call.call.call_pc, call.call.callee_record);
                }
            }
        }
        if contexts.is_empty() { return Err("NPU deployment requires a compiled callable".into()); }
        Ok(Self { contexts, bindings })
    }

    pub fn bindings(&self) -> &[OffloadBinding] { &self.bindings }
    pub fn call_count(&self) -> usize { self.contexts.len() }

    pub fn release_guest_memory(&self, memory: *mut u8, capacity: usize) -> Result<(), String> {
        let Some(context) = self.contexts.first() else { return Ok(()); };
        if !context.execution.lazy { return Ok(()); }
        let execution = &context.execution;
        let mut dirty = execution.dirty.lock()
            .map_err(|_| "resident output state requires an available lock")?;
        if dirty.is_empty() { return Ok(()); }
        let mut resident = execution.resident.lock()
            .map_err(|_| "resident executor requires an available lock")?;
        execution.materialize(&mut dirty, &mut **resident, memory as u64, capacity)
    }
}

fn fields(value: &JsonValue) -> Result<&BTreeMap<String, JsonValue>, String> {
    match value { JsonValue::Object(value) => Ok(value), _ => Err("tensor ABI requires an object".into()) }
}

fn array(value: &JsonValue) -> Result<&[JsonValue], String> {
    match value { JsonValue::Array(value) => Ok(value), _ => Err("tensor ABI requires an array".into()) }
}

fn integer(value: &JsonValue) -> Option<u64> {
    match value { JsonValue::Unsigned(value) => Some(*value),
        JsonValue::Integer(value) => u64::try_from(*value).ok(), _ => None }
}

struct Port {
    word: usize,
    dimensions: Vec<usize>,
    actual: Vec<usize>,
    element_bytes: usize,
    residency: InputResidency,
    device_writable: bool,
    padding: i64,
    /// Last-axis split: (actual head, compiled head). Elements past the
    /// actual head land past the compiled head.
    split: Option<(usize, usize)>,
    /// Bucket rows past the actual rows repeat the final actual row.
    repeat: bool,
    mutable_prefix: bool,
    leading_bytes: usize,
    index_base: i32,
    /// Attention mask whose rows must each enable a keyed position.
    keyed_rows: bool,
}

fn count(shape: &[usize]) -> Result<usize, String> {
    shape.iter().try_fold(1usize, |size, dimension| size.checked_mul(*dimension))
        .ok_or_else(|| "tensor size exceeds host width".into())
}

/// Cached positions a compiled attention bucket holds.
fn compiled_cached(stage: &PreparedStage) -> usize {
    let JsonValue::Object(bucket) = &stage.bucket else { return 0 };
    let Some(JsonValue::Object(attention)) = bucket.get("attention") else { return 0 };
    attention.get("kv_cache_size").and_then(integer).and_then(|value| usize::try_from(value).ok())
        .unwrap_or(0)
}

fn ports(stage: &PreparedStage, abi: &CallAbi, call: &polytime_fxb_compiler::hinted::ActualPorts,
    output: bool) -> Result<Vec<Port>, String>
{
    let descriptions = array(if output { &stage.outputs } else { &stage.inputs })?;
    let arguments = array(&stage.arguments)?;
    let shapes = if output { &call.outputs } else { &call.inputs };
    let cached = usize::try_from(call.cached).map_err(|_| "cached length exceeds host width")?;
    let contracts = if output { &abi.outputs } else { &abi.inputs };
    let key = if output { "output" } else { "input" };
    if shapes.len() != descriptions.len() || contracts.len() != descriptions.len() {
        return Err(format!("{key} ports require one contract each"));
    }
    descriptions.iter().zip(shapes).zip(contracts).enumerate().map(|(index, ((description, shape), contract))| {
        let port = fields(description)?;
        let dimensions = array(port.get("shape").ok_or("tensor requires shape")?)?.iter()
            .map(|value| integer(value).and_then(|value| usize::try_from(value).ok())
                .ok_or_else(|| "tensor dimension requires a host integer".to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        let actual = shape.iter().map(|&value| usize::try_from(value)
            .map_err(|_| String::from("tensor dimension exceeds host width"))).collect::<Result<Vec<_>, _>>()?;
        if actual.len() != dimensions.len() || actual.iter().zip(&dimensions).any(|(a,b)| a > b) {
            return Err(format!("{key} {index} exceeds compiled bucket"));
        }
        let word = arguments.iter().position(|argument| fields(argument).ok()
            .and_then(|argument| argument.get(key)).and_then(integer) == Some(index as u64))
            .ok_or_else(|| format!("{key} {index} requires a source argument"))?;
        let element_bytes = match port.get("dtype") {
            Some(JsonValue::String(dtype)) => match dtype.as_str() {
                "Bool" | "RawInt8" | "RawUint8" => 1,
                "Bfloat16" | "Float16" | "RawInt16" | "RawUint16" => 2,
                "Float32" | "Int32" | "RawInt32" | "RawUint32" => 4,
                "Float64" | "RawInt64" | "RawUint64" => 8,
                _ => return Err(format!("tensor element type {dtype} requires a byte width")),
            }, _ => return Err("tensor requires dtype".into()),
        };
        let device_writable = !output && contract.residency == PortResidency::Mutable;
        let residency = match contract.residency {
            PortResidency::ReadOnly => InputResidency::ReadOnly,
            PortResidency::HostUpdated => InputResidency::HostUpdated,
            PortResidency::Mutable => InputResidency::Mutable,
        };
        let padding = if !output && contract.fill == PortFill::Index { -1 } else { 0 };
        let split = (!output && contract.split_last_axis)
            .then(|| (cached, compiled_cached(stage)))
            .filter(|(head, compiled)| head != compiled);
        let repeat = !output && contract.fill == PortFill::RepeatFinalRow && actual != dimensions;
        let mutable_prefix = (device_writable || actual != dimensions)
            && actual.get(1..) == dimensions.get(1..) && padding == 0 && split.is_none() && !repeat;
        Ok(Port { word, dimensions, actual, element_bytes, residency,
            device_writable, padding, split, repeat, mutable_prefix, leading_bytes: 0, index_base: 0,
            keyed_rows: !output && contract.keyed_rows })
    }).collect()
}

fn scalar_compatible(stage: &PreparedStage, words: &[u64], abi: &CallAbi) -> bool {
    let Ok(arguments) = array(&stage.arguments) else { return false; };
    if words.len() < abi.word_count { return false; }
    arguments.iter().zip(words).enumerate().all(|(index, (argument, word))| {
        if abi.pointer_words.contains(&index) || abi.bucket_words.contains(&index) { return true; }
        if abi.symbol_words.values().any(|&symbol| symbol == index) {
            return integer(argument).is_some_and(|compiled| compiled >= *word);
        }
        if let Some(value) = integer(argument) { return value == *word; }
        if let Ok(fields) = fields(argument) {
            if let Some(value) = fields.get("f32") {
                let number = match value { JsonValue::Decimal(value) => Some(*value as f32),
                    _ => integer(value).map(|value| value as f32) };
                return number.is_some_and(|value| u64::from(value.to_bits()) == *word);
            }
        }
        true
    })
}

fn span(offset: u64, bytes: usize, capacity: usize) -> Result<usize, String> {
    let offset = usize::try_from(offset).map_err(|_| "guest address exceeds host width")?;
    if offset.checked_add(bytes).is_some_and(|end| end <= capacity) { Ok(offset) }
    else { Err("tensor extends beyond guest memory".into()) }
}

fn condition_extent(value: &JsonValue, stage: &PreparedStage, words: &[u64],
    inputs: &[Port], outputs: &[Port]) -> Result<f64, String>
{
    match value {
        JsonValue::Unsigned(value) => return Ok(*value as f64),
        JsonValue::Integer(value) => return Ok(*value as f64),
        JsonValue::Decimal(value) => return Ok(*value),
        _ => {},
    }
    let expression = fields(value)?;
    if let Some(word) = expression.get("word").and_then(integer) {
        let index = usize::try_from(word).map_err(|_| "source condition word width")?;
        let value = *words.get(index).ok_or("source condition word")?;
        let float = array(&stage.arguments)?.get(index).and_then(|value| fields(value).ok())
            .is_some_and(|fields| fields.contains_key("f32"));
        return Ok(if float { f64::from(f32::from_bits(value as u32)) } else { value as f64 });
    }
    for (name, ports) in [("input_dim", inputs), ("output_dim", outputs)] {
        if let Some(pair) = expression.get(name) {
            let pair = array(pair)?;
            if pair.len() != 2 { return Err(format!("source condition {name} requires port and axis")); }
            let port = pair.first().and_then(integer).ok_or("source condition port")? as usize;
            let axis = pair.get(1).and_then(integer).ok_or("source condition axis")? as usize;
            return ports.get(port).and_then(|port| port.actual.get(axis)).map(|value| *value as f64)
                .ok_or_else(|| format!("source condition {name} {port}:{axis}"));
        }
    }
    if let Some(port) = expression.get("input_elements").and_then(integer) {
        return Ok(count(&inputs.get(port as usize).ok_or("source condition input")?.actual)? as f64);
    }
    for name in ["add", "sub", "mul", "div"] {
        if let Some(pair) = expression.get(name) {
            let pair = array(pair)?;
            if pair.len() != 2 { return Err(format!("source condition {name} requires two operands")); }
            let lhs = condition_extent(&pair[0], stage, words, inputs, outputs)?;
            let rhs = condition_extent(&pair[1], stage, words, inputs, outputs)?;
            return Ok(match name { "add" => lhs + rhs, "sub" => lhs - rhs,
                "mul" => lhs * rhs, _ => lhs / rhs });
        }
    }
    Err("source condition requires an extent expression".into())
}

unsafe fn source_conditions(stage: &PreparedStage, words: &[u64], inputs: &[Port],
    outputs: &[Port], memory: *mut u8, capacity: usize) -> Result<(), String>
{
    let extent = |value| condition_extent(value, stage, words, inputs, outputs);
    for condition in array(&stage.source_conditions)? {
        let relation = fields(condition)?;
        let mut accepted = None;
        for name in ["positive", "nonnegative", "finite", "integer"] {
            if let Some(value) = relation.get(name) {
                let number = extent(value)?;
                accepted = Some(number.is_finite() && match name {
                    "positive" => number > 0.0, "nonnegative" => number >= 0.0,
                    "integer" => number.fract() == 0.0, _ => true,
                });
                break;
            }
        }
        for name in ["equal", "less_equal", "multiple_of"] {
            if accepted.is_some() { break; }
            if let Some(pair) = relation.get(name) {
                let pair = array(pair)?;
                if pair.len() != 2 { return Err(format!("source condition {name} requires two operands")); }
                let lhs = extent(&pair[0])?;
                let rhs = extent(&pair[1])?;
                accepted = Some(lhs.is_finite() && rhs.is_finite() && match name {
                    "equal" => lhs == rhs, "less_equal" => lhs <= rhs,
                    _ => rhs > 0.0 && lhs % rhs == 0.0,
                });
            }
        }
        if let Some(indices) = relation.get("indices") {
            let indices = fields(indices)?;
            let ordinal = indices.get("input").and_then(integer).ok_or("source index input")? as usize;
            let port = inputs.get(ordinal).ok_or("source index port")?;
            if port.element_bytes != 4 { return Err("source index port requires I32 elements".into()); }
            let upper = extent(indices.get("upper").ok_or("source index upper extent")?)?;
            if !upper.is_finite() || upper <= 0.0 || upper.fract() != 0.0 {
                return Err("source index upper extent requires a positive integer".into());
            }
            let count = count(&port.actual)?;
            let bytes = count.checked_mul(4).ok_or("source index byte extent")?;
            let offset = span(words[port.word], bytes, capacity)?;
            let allow_negative_one = matches!(indices.get("allow_negative_one"), Some(JsonValue::Bool(true)));
            for index in 0..count {
                let value = unsafe { memory.add(offset + index * 4).cast::<i32>().read_unaligned() };
                if value == -1 && allow_negative_one { continue; }
                if value < 0 || f64::from(value) >= upper {
                    return Err(format!("source input {ordinal} index {index} value {value} requires [0,{upper})"));
                }
            }
            accepted = Some(true);
        }
        if accepted != Some(true) { return Err(format!("source condition: {condition:?}")); }
    }
    Ok(())
}

/// Every row of an attention mask enables a position that holds a key at the
/// actual and at the compiled extent: a current position of a split row, any
/// position of a whole row. Bucket padding preserves the row's result then.
unsafe fn keyed_rows(words: &[u64], inputs: &[Port], memory: *mut u8, capacity: usize)
    -> Result<(), String>
{
    for (ordinal, port) in inputs.iter().enumerate().filter(|(_, port)| port.keyed_rows) {
        let width = *port.actual.last().ok_or("attention mask requires an axis")?;
        let bytes = count(&port.actual)?.checked_mul(port.element_bytes).ok_or("mask byte extent")?;
        if width == 0 || bytes == 0 { continue; }
        let offset = span(words[port.word], bytes, capacity)?;
        let mask = unsafe { std::slice::from_raw_parts(memory.add(offset), bytes) };
        let first = port.split.map_or(0, |(head, _)| head.min(width));
        let row_bytes = width * port.element_bytes;
        for (row, line) in mask.chunks_exact(row_bytes).enumerate() {
            if line[first * port.element_bytes..].iter().all(|&byte| byte == 0) {
                return Err(format!("attention mask input {ordinal} row {row} enables no keyed position"));
            }
        }
    }
    Ok(())
}

fn copy_tensor(source: &[u8], destination: &mut [u8], port: &Port,
    to_bucket: bool) -> Result<(), String>
{
    let size = count(&port.actual)?;
    if port.actual == port.dimensions && port.leading_bytes == 0 {
        destination.copy_from_slice(source);
        return Ok(());
    }
    if size == 0 { return Ok(()); }
    let last = port.actual.len().checked_sub(1).ok_or("tensor requires an axis")?;
    let width = port.actual[last];
    // Last-axis runs: [0, head) keeps its place; [head, width) starts at the
    // compiled head.
    let (head, compiled_head) = port.split.unwrap_or((width, width));
    let head = head.min(width);
    let runs = [(0, 0, head), (head, compiled_head, width - head)];
    for linear in (0..size).step_by(width.max(1)) {
        let mut remainder = linear / width.max(1);
        let mut physical = 0usize;
        let mut stride = port.dimensions[last];
        for axis in (0..last).rev() {
            let coordinate = remainder % port.actual[axis];
            remainder /= port.actual[axis];
            physical += coordinate * stride;
            stride *= port.dimensions[axis];
        }
        for &(from_column, into_column, length) in &runs {
            if length == 0 { continue; }
            let actual = (linear + from_column) * port.element_bytes;
            let compiled = (physical + into_column) * port.element_bytes + port.leading_bytes;
            let bytes = length * port.element_bytes;
            let (from, into) = if to_bucket { (actual, compiled) } else { (compiled, actual) };
            destination[into..into + bytes].copy_from_slice(&source[from..from + bytes]);
        }
    }
    if to_bucket && port.repeat && port.actual.get(1..) == port.dimensions.get(1..) {
        let rows = port.actual[0];
        let row = count(&port.dimensions[1..])?.checked_mul(port.element_bytes)
            .ok_or("tensor row exceeds host width")?;
        if rows > 0 {
            let final_row = (rows - 1) * row + port.leading_bytes;
            for target in rows..port.dimensions[0] {
                destination.copy_within(final_row..final_row + row, target * row + port.leading_bytes);
            }
        }
    }
    Ok(())
}

/// How one guest call ended: on the device, or declined to its source body
/// before any device work, with the reason.
pub(crate) enum Outcome { Executed, Declined(String) }

unsafe fn execute(context: &CallContext, file: *mut u64, memory: *mut u8,
    capacity: usize) -> Result<Outcome, String>
{
    let execution = &context.execution;
    if execution.lazy { execution.establish_guest_memory(memory, capacity)?; }
    let word_bytes = context.word_count.checked_mul(8).ok_or("argument array exceeds host width")?;
    let offset = span(unsafe { *file }, word_bytes, capacity)?;
    if execution.lazy {
        let mut dirty = execution.dirty.lock().map_err(|_| "resident output state requires an available lock")?;
        let mut resident = execution.resident.lock().map_err(|_| "resident executor requires an available lock")?;
        execution.materialize(&mut dirty, &mut **resident, memory as u64 + offset as u64, word_bytes)?;
    }
    let words = (0..context.word_count).map(|index| unsafe {
        memory.add(offset + index * 8).cast::<u64>().read_unaligned()
    }).collect::<Vec<_>>();
    let mut key = words.clone();
    for &index in &context.pointer_words { key[index] = 0; }
    let plan = {
        let mut plans = context.plans.lock().map_err(|_| "resident call plans require an available lock")?;
        if let Some(plan) = plans.get(&key) { Arc::clone(plan) }
        else {
            let mut selected: Option<(usize, CallPlan)> = None;
            let mut actual = None;
            for &ordinal in &context.stages {
                let stage = &execution.prepared.stages[ordinal];
                let abi = execution.calls.get(&stage.entry)
                    .ok_or_else(|| format!("resident entry {} requires its call contract", stage.entry))?;
                if !scalar_compatible(stage, &words, abi) { continue; }
                if actual.is_none() {
                    match abi.actual_ports(&words) {
                        Ok(ports) => actual = Some(ports),
                        Err(reason) => return Ok(Outcome::Declined(reason)),
                    }
                }
                let Some(call) = actual.as_ref() else { continue; };
                let (Ok(inputs), Ok(outputs)) = (ports(stage, abi, call, false), ports(stage, abi, call, true))
                    else { continue; };
                let cost = inputs.iter().chain(&outputs).try_fold(0usize, |sum, port|
                    count(&port.dimensions)?.checked_mul(port.element_bytes).and_then(|bytes| sum.checked_add(bytes))
                        .ok_or_else(|| "compiled ports exceed host width".to_string()))?;
                if selected.as_ref().is_none_or(|(held, _)| cost < *held) {
                    selected = Some((cost, CallPlan { ordinal, inputs, outputs }));
                }
            }
            let Some((_, plan)) = selected else {
                return Ok(Outcome::Declined("source arguments match no compiled EDF bucket".into()));
            };
            let plan = Arc::new(plan);
            if plans.len() >= 256 { plans.pop_first(); }
            plans.insert(key, Arc::clone(&plan));
            plan
        }
    };
    let ordinal = plan.ordinal;
    let inputs = &plan.inputs;
    let outputs = &plan.outputs;
    let mut dirty = execution.dirty.lock().map_err(|_| "resident output state requires an available lock")?;
    let mut resident = execution.resident.lock().map_err(|_| "resident executor requires an available lock")?;
    let mut device_inputs = vec![false; inputs.len()];
    if execution.lazy {
        let stage = &execution.prepared.stages[ordinal];
        let abi = execution.calls.get(&stage.entry).ok_or("resident entry requires its call contract")?;
        let condition_indices = array(&stage.source_conditions)?.iter().filter_map(|condition|
            fields(condition).ok()?.get("indices").and_then(|indices| fields(indices).ok())
                .and_then(|indices| indices.get("input")).and_then(integer))
            .map(|ordinal| ordinal as usize).collect::<Vec<_>>();
        for (index, port) in inputs.iter().enumerate() {
            let bytes = count(&port.actual)?.checked_mul(port.element_bytes).ok_or("input byte extent")?;
            let offset = span(words[port.word], bytes, capacity)?;
            let address = memory as u64 + offset as u64;
            let intersects = dirty.iter().any(|output| {
                let end = address.saturating_add(bytes as u64);
                address < output.address.saturating_add(output.bytes as u64) && output.address < end
            });
            if !intersects { continue; }
            let needs_host = port.index_base != 0 || condition_indices.contains(&index)
                || abi.inputs.iter().any(|port| port.written_rows == Some(index));
            let packed_bytes = if port.mutable_prefix {
                port.leading_bytes.checked_add(bytes).ok_or("input prefix extent")?
            } else if port.actual == port.dimensions { bytes }
            else { count(&port.dimensions)?.checked_mul(port.element_bytes).ok_or("input bucket extent")? };
            let identity = address;
            // Rows an earlier call wrote into this mutable input stay in its
            // device allocation; the call reads them there.
            if port.device_writable && !needs_host && dirty.iter().filter(|held| {
                    let end = address.saturating_add(bytes as u64);
                    address < held.address.saturating_add(held.bytes as u64) && held.address < end
                }).all(|held| held.input && held.port_base == address
                    && resident.input_layouts_agree(held.stage, held.port, ordinal, index))
                && resident.can_reuse_mutable_input(ordinal, index, identity) {
                device_inputs[index] = true;
                continue;
            }
            let same_output = dirty.iter().any(|output|
                output.address == address && output.bytes >= bytes);
            if !needs_host && !port.device_writable && same_output && resident.can_reuse_device_input(
                ordinal, index, identity, packed_bytes as u64) {
                if resident.output_shares_input_block(ordinal, index) {
                    execution.materialize(&mut dirty, &mut **resident, address, bytes)?;
                }
                device_inputs[index] = true;
            } else {
                execution.materialize(&mut dirty, &mut **resident, address, bytes)?;
            }
        }
        for output in outputs {
            let bytes = count(&output.actual)?.checked_mul(output.element_bytes).ok_or("output byte extent")?;
            let offset = span(words[output.word], bytes, capacity)?;
            let address = memory as u64 + offset as u64;
            let end = address.checked_add(bytes as u64).ok_or("output address extent")?;
            // Held outputs keep their own tensor allocations; only bytes this
            // output overlaps in part come back first.
            let preserved = dirty.iter().copied().filter(|held| {
                let held_end = held.address.saturating_add(held.bytes as u64);
                address < held_end && held.address < end
                    && !(address <= held.address && held_end <= end)
            }).collect::<Vec<_>>();
            for held in preserved {
                execution.materialize(&mut dirty, &mut **resident, held.address, held.bytes)?;
            }
        }
    }
    if let Err(reason) = unsafe { source_conditions(&execution.prepared.stages[ordinal], &words,
        &inputs, &outputs, memory, capacity) } {
        return Ok(Outcome::Declined(reason));
    }
    if let Err(reason) = unsafe { keyed_rows(&words, inputs, memory, capacity) } {
        return Ok(Outcome::Declined(reason));
    }
    let mut changed = BTreeMap::new();
    if let Some(abi) = execution.calls.get(&execution.prepared.stages[ordinal].entry) {
        let written = abi.inputs.iter().enumerate()
            .filter_map(|(target, port)| port.written_rows.map(|indices| (target, indices)));
        for (target, indices) in written {
            let port = inputs.get(target).ok_or("indexed mutable input ordinal")?;
            let index = inputs.get(indices).ok_or("mutable row index input ordinal")?;
            if !port.device_writable || !port.mutable_prefix || index.element_bytes != 4 {
                return Err("indexed mutable rows require a writable row prefix and I32 indices".into());
            }
            let rows = *port.actual.first().ok_or("indexed mutable row dimension")?;
            let stride = count(&port.actual[1..])?.checked_mul(port.element_bytes)
                .ok_or("indexed mutable row byte width")?;
            let bytes = count(&index.actual)?.checked_mul(4).ok_or("mutable row index extent")?;
            let offset = span(words[index.word], bytes, capacity)?;
            let source = unsafe { std::slice::from_raw_parts(memory.add(offset), bytes) };
            let mut ranges = Vec::new();
            for value in source.chunks_exact(4) {
                let row = i32::from_le_bytes(value.try_into().unwrap());
                if row == -1 { continue; }
                let row = usize::try_from(row).map_err(|_| "mutable row index sign")?;
                if row >= rows { return Err("mutable row index extent".into()); }
                let start = row.checked_mul(stride).and_then(|at| at.checked_add(port.leading_bytes))
                    .ok_or("mutable row byte address")?;
                ranges.push((start as u64, stride as u64));
            }
            ranges.sort_unstable();
            let mut joined: Vec<(u64, u64)> = Vec::new();
            for (start, length) in ranges {
                if let Some(last) = joined.last_mut().filter(|last| start <= last.0 + last.1) {
                    last.1 = (last.0 + last.1).max(start + length) - last.0;
                } else { joined.push((start, length)); }
            }
            changed.insert(target, joined);
        }
    }
    let mut scratch = execution.scratch.lock().map_err(|_| "resident scratch requires an available lock")?;
    let scratch = scratch.entry(ordinal).or_default();
    scratch.inputs.resize_with(inputs.len(), Vec::new);
    scratch.outputs.resize_with(outputs.len(), Vec::new);
    scratch.mutables.resize_with(inputs.len(), Vec::new);
    let mut input_storage = Vec::with_capacity(inputs.len());
    for ((port, destination), &device_input) in inputs.iter().zip(&mut scratch.inputs).zip(&device_inputs) {
        let bytes = count(&port.actual)?.checked_mul(port.element_bytes).ok_or("input size exceeds host width")?;
        let offset = span(words[port.word], bytes, capacity)?;
        let source = unsafe { std::slice::from_raw_parts(memory.add(offset), bytes) };
        let source = if port.index_base != 0 {
            if port.element_bytes != 4 { return Err("index base requires I32 elements".into()); }
            let mut adjusted = Vec::with_capacity(bytes);
            for element in source.chunks_exact(4) {
                let value = i32::from_le_bytes(element.try_into().unwrap())
                    .checked_add(port.index_base).ok_or("index base exceeds I32 width")?;
                adjusted.extend_from_slice(&value.to_le_bytes());
            }
            Cow::Owned(adjusted)
        } else { Cow::Borrowed(source) };
        if device_input {
            destination.resize(if port.mutable_prefix { port.leading_bytes + source.len() }
                else if port.actual == port.dimensions { source.len() }
                else { count(&port.dimensions)?.checked_mul(port.element_bytes)
                    .ok_or("resident input bucket extent")? }, 0);
            input_storage.push(Cow::Borrowed(destination.as_slice()));
            continue;
        }
        if port.mutable_prefix {
            destination.resize(port.leading_bytes + source.len(), 0);
            destination[..port.leading_bytes].fill(0);
            destination[port.leading_bytes..].copy_from_slice(&source);
            input_storage.push(Cow::Borrowed(destination.as_slice()));
            continue;
        }
        if port.actual == port.dimensions && !port.device_writable && port.leading_bytes == 0 {
            input_storage.push(source);
            continue;
        }
        destination.resize(count(&port.dimensions)?.checked_mul(port.element_bytes)
            .ok_or("input bucket exceeds host width")?, 0);
        destination.fill(0);
        if port.padding != 0 {
            let padding = port.padding.to_le_bytes();
            for item in destination.chunks_exact_mut(port.element_bytes) {
                item.copy_from_slice(&padding[..port.element_bytes]);
            }
        }
        copy_tensor(&source, destination, port, true)?;
        input_storage.push(Cow::Borrowed(destination.as_slice()));
    }
    for (port, storage) in outputs.iter().zip(&mut scratch.outputs) {
        let shape = if port.actual.get(1..) == port.dimensions.get(1..) {
            &port.actual
        } else { &port.dimensions };
        let bytes = count(shape)?.checked_mul(port.element_bytes)
            .ok_or("output bucket exceeds host width")?;
        storage.resize(bytes, 0);
    }
    let input_spans = inputs.iter().zip(&input_storage).zip(&device_inputs).map(|((port, bytes), &device)| InputTensor {
        identity: (memory as usize as u64).wrapping_add(words[port.word]), bytes,
        residency: if device && port.device_writable { InputResidency::DeviceResidentMutable }
            else if device { InputResidency::DeviceResident } else { port.residency },
        zero_padded_prefix: port.mutable_prefix,
    }).collect::<Vec<_>>();
    let mut output_spans = outputs.iter().zip(&mut scratch.outputs).enumerate().map(|(ordinal, (port, bytes))| OutputTensor {
        ordinal, identity: (memory as usize as u64).wrapping_add(words[port.word]), bytes,
    }).collect::<Vec<_>>();
    for ((port, source), destination) in inputs.iter().zip(&input_storage).zip(&mut scratch.mutables) {
        if port.device_writable {
            destination.resize(source.len(), 0);
            destination.copy_from_slice(source);
        }
    }
    let mut mutable_spans = inputs.iter().zip(&mut scratch.mutables).enumerate()
        .filter(|(_, (port, _))| port.device_writable)
        .map(|(index, (_, source))| (index, source.as_mut_slice())).collect::<Vec<_>>();
    let mut deferred = vec![false; outputs.len()];
    let mut deferred_inputs = vec![false; inputs.len()];
    if execution.lazy {
        for (index, (port, output)) in outputs.iter().zip(&output_spans).enumerate() {
            let bytes = count(&port.actual)?.checked_mul(port.element_bytes).ok_or("output byte extent")?;
            let offset = span(words[port.word], bytes, capacity)?;
            let address = (memory as u64).checked_add(offset as u64).ok_or("output address extent")?;
            let stop = address.checked_add(bytes as u64).ok_or("output address extent")?;
            let alias = outputs.iter().enumerate().any(|(other, port)| {
                if other == index { return false; }
                let Ok(size) = count(&port.actual).and_then(|size|
                    size.checked_mul(port.element_bytes).ok_or_else(|| "output byte extent".to_string())) else {
                    return true;
                };
                let at = (memory as u64).saturating_add(words[port.word]);
                address < at.saturating_add(size as u64) && at < stop
            }) || inputs.iter().any(|port| {
                let Ok(size) = count(&port.actual).and_then(|size|
                    size.checked_mul(port.element_bytes).ok_or_else(|| "input byte extent".to_string())) else {
                    return true;
                };
                let at = (memory as u64).saturating_add(words[port.word]);
                address < at.saturating_add(size as u64) && at < stop
            });
            let heap_end = (memory as u64).saturating_add(execution.heap_end);
            deferred[index] = execution.prepared.stages[ordinal].guarded_outputs
                .get(index).copied().unwrap_or(false)
                && output.bytes.len() == bytes && stop <= heap_end && !alias
                && resident.can_defer_output(ordinal, index);
        }
        resident.invoke(ordinal, &input_spans, &mut output_spans)?;
        for (index, output) in output_spans.iter().enumerate() {
            deferred[index] &= resident.holds_output(ordinal, index, output.identity);
        }
        // Rows a call writes into a mutable input stay in its device
        // allocation until the guest reads them or another layout needs them.
        for (index, port) in inputs.iter().enumerate() {
            if !port.device_writable { continue; }
            let identity = (memory as u64).wrapping_add(words[port.word]);
            let bytes = count(&port.actual)?.checked_mul(port.element_bytes).ok_or("mutable input extent")?;
            let heap_end = (memory as u64).saturating_add(execution.heap_end);
            deferred_inputs[index] = port.mutable_prefix && port.leading_bytes == 0
                && identity.saturating_add(bytes as u64) <= heap_end
                && resident.can_reuse_mutable_input(ordinal, index, identity);
            if device_inputs[index] && !deferred_inputs[index] {
                return Err("device-resident mutable input requires its device allocation".into());
            }
        }
        mutable_spans.retain(|(index, _)| !deferred_inputs[*index]);
        let mut eager_spans = output_spans.iter_mut().enumerate()
            .filter(|(index, _)| !deferred[*index])
            .map(|(_, output)| OutputTensor {
                ordinal: output.ordinal, identity: output.identity, bytes: &mut *output.bytes,
            }).collect::<Vec<_>>();
        if !eager_spans.is_empty() || !mutable_spans.is_empty() {
            resident.download_result_spans(ordinal, &mut eager_spans, &mut mutable_spans, &changed)?;
        }
        drop(eager_spans);
        for port in outputs {
            let bytes = count(&port.actual)?.checked_mul(port.element_bytes).ok_or("output byte extent")?;
            let offset = span(words[port.word], bytes, capacity)?;
            let address = (memory as u64).checked_add(offset as u64).ok_or("output address extent")?;
            let stop = address.checked_add(bytes as u64).ok_or("output address extent")?;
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
        for (index, port) in outputs.iter().enumerate() {
            if !deferred[index] { continue; }
            let bytes = count(&port.actual)?.checked_mul(port.element_bytes).ok_or("output byte extent")?;
            let row_bytes = port.actual.last().copied().unwrap_or(1)
                .checked_mul(port.element_bytes).ok_or("output row extent")?.max(1);
            let offset = span(words[port.word], bytes, capacity)?;
            let address = (memory as u64).checked_add(offset as u64).ok_or("output address extent")?;
            let output = DirtyOutput { stage: ordinal, port: index,
                port_base: address, port_bytes: bytes, row_bytes, address, bytes, input: false };
            execution.change_pages(output, true);
            dirty.push(output);
        }
        for (index, port) in inputs.iter().enumerate() {
            if !deferred_inputs[index] { continue; }
            let bytes = count(&port.actual)?.checked_mul(port.element_bytes).ok_or("mutable input extent")?;
            let row_bytes = count(port.actual.get(1..).unwrap_or(&[]))?.checked_mul(port.element_bytes)
                .ok_or("mutable row extent")?.max(1);
            let offset = span(words[port.word], bytes, capacity)?;
            let base = (memory as u64).checked_add(offset as u64).ok_or("mutable input address")?;
            let ranges = changed.get(&index).cloned().unwrap_or_else(|| vec![(0, bytes as u64)]);
            for (start, length) in ranges {
                let end = start.checked_add(length).ok_or("mutable row range")?.min(bytes as u64);
                if start >= end { continue; }
                let (address, stop) = (base + start, base + end);
                let mut held = 0;
                while held < dirty.len() {
                    let previous = dirty[held];
                    let previous_stop = previous.address.saturating_add(previous.bytes as u64);
                    if address <= previous.address && previous_stop <= stop {
                        execution.change_pages(previous, false);
                        dirty.swap_remove(held);
                    } else { held += 1; }
                }
                let rows = DirtyOutput { stage: ordinal, port: index, port_base: base,
                    port_bytes: bytes, row_bytes, address, bytes: (end - start) as usize, input: true };
                execution.change_pages(rows, true);
                dirty.push(rows);
            }
        }
    } else {
        resident.invoke_and_download(ordinal, &input_spans, &mut output_spans, &mut mutable_spans, &changed)?;
    }
    drop(input_spans);
    drop(input_storage);
    drop(mutable_spans);
    for ((port, source), &deferred) in inputs.iter().zip(&scratch.mutables).zip(&deferred_inputs) {
        if port.device_writable && !deferred {
            let bytes = count(&port.actual)?.checked_mul(port.element_bytes).ok_or("mutable input exceeds host width")?;
            let offset = span(words[port.word], bytes, capacity)?;
            let destination = unsafe { std::slice::from_raw_parts_mut(memory.add(offset), bytes) };
            if port.mutable_prefix { destination.copy_from_slice(&source[port.leading_bytes..]); }
            else { copy_tensor(&source, destination, port, false)?; }
        }
    }
    for ((port, source), &deferred) in outputs.iter().zip(&scratch.outputs).zip(&deferred) {
        if deferred { continue; }
        let bytes = count(&port.actual)?.checked_mul(port.element_bytes).ok_or("output size exceeds host width")?;
        let offset = span(words[port.word], bytes, capacity)?;
        let destination = unsafe { std::slice::from_raw_parts_mut(memory.add(offset), bytes) };
        if source.len() == bytes { destination.copy_from_slice(&source); }
        else { copy_tensor(&source, destination, port, false)?; }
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
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        execute(&*context, file, memory, capacity)
    }));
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
