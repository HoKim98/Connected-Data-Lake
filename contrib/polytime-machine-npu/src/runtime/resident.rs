//! Resident device stages, tensor transfers and private PE argument tables.

use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{
    Arc, Barrier, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use super::{
    driver::{DeviceBuffer, DmaDirection, DmaTransfer, RngdSession},
    write_watch::WriteWatch,
};
use crate::consts::runtime::resident::PROFILE_CALLS;
use crate::consts::runtime::write_watch::{HOT_BYTES, HOT_CALLS, QUIET_RUNS};
use crate::layout::{CopyFragment, CopySlice, TaskTensorBinding};
use crate::stage::{DeviceStage, PublicPort, StageSet};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum InputResidency {
    HostUpdated,
    ReadOnly,
    Mutable,
    DeviceResident,
    DeviceResidentMutable,
}

pub(crate) struct InputPort<'a> {
    pub(crate) ordinal: usize,
    /// Stable address in the guest memory, independent of padding scratch.
    pub(crate) identity: u64,
    pub(crate) bytes: &'a [u8],
    pub(crate) residency: InputResidency,
    pub(crate) zero_padded_prefix: bool,
    /// The caller observed no host write to these bytes since this
    /// identity's previous call: a read-only input skips the write watch and
    /// a host-updated input skips its comparison.
    pub(crate) unwritten: bool,
    /// Byte ranges `[start, end)` the host wrote or touched since this
    /// identity's previous call, every other byte unwritten: a host-updated
    /// input compares these alone.
    pub(crate) changed: Option<&'a [(u64, u64)]>,
}

/// One device-held byte range of a tensor: an output port's bytes, or rows
/// a call wrote in place into a mutable input, in the layout of `stage`.
pub(crate) struct HeldPiece<'a> {
    pub(crate) stage: usize,
    pub(crate) port: usize,
    pub(crate) identity: u64,
    /// Mutable input rows in place of output bytes.
    pub(crate) input: bool,
    /// The tensor's public host bytes: pieces of one tensor share them.
    pub(crate) bytes: *mut u8,
    pub(crate) size: usize,
    pub(crate) offset: u64,
    pub(crate) length: u64,
    pub(crate) marker: core::marker::PhantomData<&'a mut [u8]>,
}

impl<'a> HeldPiece<'a> {
    /// SAFETY: the caller holds the tensor's host bytes for the piece's
    /// lifetime, and no other reference to them is live.
    unsafe fn host(&self) -> &'a mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.bytes, self.size) }
    }
}

pub(crate) struct OutputPort<'a> {
    pub(crate) ordinal: usize,
    pub(crate) identity: u64,
    /// Host-visible contiguous prefix; the complete bucket remains on device.
    pub(crate) bytes: &'a mut [u8],
}

#[derive(Clone, Debug)]
pub(crate) struct ResidentTask {
    pub(crate) chip: usize,
    pub(crate) group: usize,
    pub(crate) task_id: u32,
}

pub(crate) struct ResidentStage {
    pub(crate) compiled: DeviceStage,
    pub(crate) tasks: Vec<ResidentTask>,
    pub(crate) constants: Vec<Option<DeviceBuffer>>,
    pub(crate) stacks: Vec<Vec<Option<DeviceBuffer>>>,
    fallback_blocks: Vec<Vec<Option<DeviceBuffer>>>,
    active_blocks: Vec<Vec<DeviceBuffer>>,
    active_inputs: Vec<u64>,
    /// Per input port: the last call's host bytes equal the call before's.
    unchanged_inputs: Vec<bool>,
    /// The watched ranges of the last call and what it met.
    quiet: Option<Quiet>,
    /// The parts of the watched ranges on hot pages at a hot epoch.
    edges: Option<Edges>,
    /// Per input port: the device buffers the last call bound for a
    /// read-only input the write watch met unwritten.
    kept: Vec<Option<Kept>>,
    /// The input buffers the last call bound, as bound and sorted.
    occupied: Option<(Bound, Bound)>,
    /// The last call's split of its read-only inputs.
    split: Option<Split>,
    input_plans: Arc<Vec<ResidentPort>>,
    output_plans: Arc<Vec<ResidentPort>>,
}

/// The (chip, address) of each buffer a call bound.
type Bound = Vec<(usize, u64)>;

/// The binding a read-only input's last call took: its identity and host
/// bytes, the kept epoch then, its block index, the first chip's buffer and
/// the device buffers of every chip.
#[derive(Clone)]
struct Kept {
    identity: u64,
    bytes: (u64, usize),
    epoch: u64,
    block: usize,
    buffer: DeviceBuffer,
    buffers: Vec<DeviceBuffer>,
}

/// A change to `identity`'s allocations, generation or current buffers ends
/// every kept binding of it.
fn touch(kept: &BTreeSet<u64>, epoch: &mut u64, identity: u64) {
    if kept.contains(&identity) {
        *epoch += 1;
    }
}

/// The parts of a stage's watched ranges on hot pages at hot epoch
/// `epoch`: per range there, its index, its input's position in the call's
/// inputs and its byte offsets on those pages.
struct Edges {
    epoch: u64,
    ranges: Vec<(u64, u64)>,
    parts: Vec<EdgePart>,
}

/// One watched range on hot pages: its index, its input's position and its
/// byte offsets there.
type EdgePart = (usize, usize, Vec<(u64, u64)>);

/// A call's read-only input ranges split by the hot counts at version
/// `version`: the candidates, the hot ones, the watched ones, and per watched
/// range whether the counts held it.
struct Split {
    version: u64,
    candidates: Vec<(usize, (u64, u64))>,
    hot: Vec<(usize, (u64, u64))>,
    watched: Vec<(usize, (u64, u64))>,
    counted: Vec<bool>,
}

/// What a stage's last call watched: the write watch's epoch after it, the
/// watched ranges and which of them the call met written.
struct Quiet {
    epoch: u64,
    ranges: Vec<(u64, u64)>,
    written: Vec<bool>,
}

#[derive(Clone, Debug, PartialEq)]
struct TensorLayout {
    size: u64,
    shared: bool,
    /// Canonical Host-to-device fragments for both input and output ports.
    fragments: Vec<Vec<CopyFragment>>,
    spans: Arc<Vec<Vec<(u64, u64, u64)>>>,
}

impl TensorLayout {
    /// Layouts that share their spans came from one layout: their fragments
    /// agree.
    fn accepts(&self, requested: &Self) -> bool {
        self.size == requested.size
            && (self.shared || !requested.shared)
            && (Arc::ptr_eq(&self.spans, &requested.spans)
                || self.fragments == requested.fragments)
    }

    fn covers_prefix(&self, requested: &Self, bytes: u64) -> bool {
        if self.accepts(requested) {
            return true;
        }
        if (!self.shared && requested.shared)
            || self.spans.len() != requested.spans.len()
        {
            return false;
        }
        self.spans.iter().zip(requested.spans.iter()).all(
            |(available, requested)| {
                requested.iter().all(|&(host, device, length)| {
                    let end = host.saturating_add(length).min(bytes);
                    let mut cursor = host;
                    while cursor < end {
                        let next = available
                            .iter()
                            .filter_map(|&(begin, offset, count)| {
                                let stop = begin.checked_add(count)?;
                                if begin <= cursor
                                    && cursor < stop
                                    && offset.checked_add(cursor - begin)
                                        == device.checked_add(cursor - host)
                                {
                                    Some(stop.min(end))
                                } else {
                                    None
                                }
                            })
                            .max();
                        let Some(next) = next else {
                            return false;
                        };
                        cursor = next;
                    }
                    true
                })
            },
        )
    }
}

struct ResidentPort {
    binding: TaskTensorBinding,
    layout: TensorLayout,
    reusable: bool,
    padding: Vec<bool>,
    transfers: Arc<Vec<Vec<(u64, u64, u64)>>>,
    downloads: Arc<Vec<Vec<(u64, u64, u64)>>>,
    ordered_downloads: Vec<bool>,
    disjoint_downloads: bool,
    /// The host bytes from zero the downloads of every chip write together.
    covered: u64,
}

struct TensorAllocation {
    layout: TensorLayout,
    buffers: Vec<Vec<DeviceBuffer>>,
    current: usize,
    initialized: bool,
    generation: u64,
    output_padding: bool,
    zero_tail_after: Option<u64>,
}

/// Host-to-device bytes a program moved, by the residency its callers
/// declared: read-only inputs (constants) and every other input.
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct Moved {
    pub(crate) read_only: u64,
    pub(crate) other: u64,
}

/// A mutable program owns its driver rings and serializes the model schedule.
/// Program images, constant arenas and DRAM stacks load during construction.
pub(crate) struct ResidentProgram {
    pub(crate) stages: Vec<ResidentStage>,
    sessions: Vec<RngdSession>,
    workers: rayon::ThreadPool,
    tensors: BTreeMap<u64, Vec<TensorAllocation>>,
    /// Device buffers of retired tensors (one buffer per chip, with their
    /// shared kind) a later tensor takes before the arena grows.
    spare: Vec<(bool, Vec<DeviceBuffer>)>,
    generations: BTreeMap<u64, u64>,
    host_contents: BTreeMap<u64, Vec<u8>>,
    /// Identities a call compared as a host-updated or mutable input: an
    /// output of one of them keeps a host record for that comparison.
    compared_inputs: BTreeSet<u64>,
    /// Output ports `(stage, port)` whose stage writes every byte of their
    /// layout: a fresh allocation of one takes no clearing.
    whole_outputs: BTreeSet<(usize, usize)>,
    zeroes: Vec<u8>,
    zero_buffers: Vec<Option<DeviceBuffer>>,
    timing: Option<ResidentTiming>,
    /// Host write tracking that keeps read-only inputs device resident until
    /// their host bytes change. Without it every read-only input compares its
    /// host bytes on each call.
    watch: Option<WriteWatch>,
    /// Read-only input ranges of at most [`HOT_BYTES`] the watch met written
    /// at consecutive calls, with the count; from [`HOT_CALLS`] on a range
    /// leaves the watch and every call compares its bytes.
    hot: BTreeMap<(u64, u64), u32>,
    /// Counts every change of [`Self::hot`].
    hot_version: u64,
    /// Per watched range on hot pages: its bytes there as the last call met
    /// them.
    edge_contents: BTreeMap<(u64, u64), Vec<u8>>,
    /// Identities whose bindings a stage keeps ([`ResidentStage::kept`]).
    kept: BTreeSet<u64>,
    /// Counts the changes that reached a kept identity: a kept binding holds
    /// while the count stands.
    kept_epoch: u64,
    moved: Moved,
}

#[derive(Default)]
struct ResidentTiming {
    calls: u64,
    inputs: Duration,
    input_transfer: Duration,
    cleared_bytes: u64,
    /// Host-to-device bytes; a resident tensor contributes on change only.
    uploaded_bytes: u64,
    /// Read-only inputs whose host pages were written since their last call.
    written_inputs: u64,
    tasks: Duration,
    outputs: Duration,
    total: Duration,
    ports: BTreeMap<(usize, usize, u8), (u64, u64)>,
    /// Device-to-host spans of 64 KiB and more reported so far.
    download_spans: u32,
    /// Host time of the input ports' preparation, and of the output ports'
    /// and the task arguments'.
    input_loop: Duration,
    output_loop: Duration,
    /// Host-updated input bytes compared with their last call's copy, in
    /// all and by (stage, port).
    compared_bytes: u64,
    compared: BTreeMap<(usize, usize), u64>,
    /// The sums at the last window report: calls, input loop, output loop,
    /// input transfers, tasks, outputs (microseconds).
    window: [u128; 6],
}

impl ResidentTiming {
    /// The means per call since the last window report.
    fn report_window(&mut self) {
        let now = [
            u128::from(self.calls),
            self.input_loop.as_micros(),
            self.output_loop.as_micros(),
            self.input_transfer.as_micros(),
            self.tasks.as_micros(),
            self.outputs.as_micros(),
        ];
        let calls = (now[0] - self.window[0]).max(1);
        let mean = |index: usize| (now[index] - self.window[index]) / calls;
        ::wasm_direct_core::tracing::info!(
            "Polytime resident window calls={} input_loop_us={} output_loop_us={} input_transfer_us={} \
            task_us={} output_us={}",
            now[0],
            mean(1),
            mean(2),
            mean(3),
            mean(4),
            mean(5)
        );
        self.window = now;
    }

    /// The sums since the program was built, and the eight widest compared
    /// ports.
    fn report(&self) {
        ::wasm_direct_core::tracing::info!(
            "Polytime resident timing calls={} input_us={} input_transfer_us={} cleared_bytes={} uploaded_bytes={} written_inputs={} task_us={} output_us={} total_us={}",
            self.calls,
            self.inputs.as_micros(),
            self.input_transfer.as_micros(),
            self.cleared_bytes,
            self.uploaded_bytes,
            self.written_inputs,
            self.tasks.as_micros(),
            self.outputs.as_micros(),
            self.total.as_micros()
        );
        ::wasm_direct_core::tracing::info!(
            "Polytime resident preparation input_loop_us={} output_loop_us={} compared_bytes={} widest {:?}",
            self.input_loop.as_micros(),
            self.output_loop.as_micros(),
            self.compared_bytes,
            {
                let mut widest = self
                    .compared
                    .iter()
                    .map(|(&port, &bytes)| (bytes, port))
                    .collect::<Vec<_>>();
                widest.sort_unstable_by(|a, b| b.cmp(a));
                widest.truncate(8);
                widest
            }
        );
        ::wasm_direct_core::tracing::info!(
            "Polytime resident ports {:?}",
            self.ports
        );
    }
}

impl Drop for ResidentProgram {
    fn drop(&mut self) {
        if let Some(timing) = &self.timing {
            timing.report();
        }
    }
}

impl ResidentProgram {
    /// `stage_members` follows compiler PreparedStage ordinals exactly.
    /// Sessions arrive with their ATU, bootstrap and PE nodes configured.
    pub(crate) fn load(
        set: StageSet,
        stage_members: &[String],
        mut sessions: Vec<RngdSession>,
    ) -> Result<Self, String> {
        if sessions.is_empty() {
            return Err("resident requires an active chip session".into());
        }
        let compiled_stages = stage_members
            .iter()
            .map(|member| set.stage(member))
            .collect::<Result<Vec<_>, _>>()?;
        let mut stack_sizes = BTreeMap::<(usize, String), u64>::new();
        for compiled in &compiled_stages {
            if compiled.chip_count != sessions.len() {
                return Err(format!(
                    "stage chip count {} requires {} sessions",
                    compiled.chip_count, compiled.chip_count
                ));
            }
            for (chip, session) in sessions.iter().enumerate() {
                if compiled.clusters_per_chip != session.group_count() {
                    return Err(format!(
                        "stage chip {chip} requires {} PE groups",
                        compiled.clusters_per_chip
                    ));
                }
            }
            for (ordinal, stack) in compiled.stacks.iter().enumerate() {
                stack_sizes
                    .entry((ordinal, stack.block.kind.clone()))
                    .and_modify(|size| *size = (*size).max(stack.block.size))
                    .or_insert(stack.block.size);
            }
        }
        let mut stack_pool = Vec::new();
        let zeroes = vec![0u8; 4 << 20];
        let mut zero_buffers = Vec::with_capacity(sessions.len());
        for session in &mut sessions {
            session
                .reserve_shared_arena()
                .map_err(|error| format!("shared arena: {error}"))?;
            for group in 0..session.group_count() {
                session.init_runtime(group, 600_000).map_err(|error| {
                    format!("runtime of PE group {group}: {error}")
                })?;
            }
            let zero = session
                .allocate(zeroes.len() as u64, 256)
                .map_err(|error| format!("zero buffer: {error}"))?;
            session
                .upload(zero.address, &zeroes)
                .map_err(|error| format!("zero buffer upload: {error}"))?;
            zero_buffers.push(Some(zero));
            let mut pool = BTreeMap::new();
            for (key, &size) in &stack_sizes {
                let allocation = allocate_block(session, size, &key.1)?;
                if let Some(buffer) = allocation {
                    let mut copies = Vec::new();
                    clear_chunks(
                        &mut copies,
                        zero,
                        buffer.address,
                        buffer.size,
                    );
                    session.copy_hbm_many(&copies).map_err(|error| {
                        format!("stack clear of {}: {error}", key.1)
                    })?;
                }
                pool.insert(key.clone(), allocation);
            }
            stack_pool.push(pool);
        }
        let mut stages = Vec::new();
        // Equal layouts of every stage share one layout.
        let mut known = Vec::new();
        for (ordinal, (member, compiled)) in
            stage_members.iter().zip(compiled_stages).enumerate()
        {
            let task_id = u32::try_from(ordinal + 1)
                .map_err(|error| error.to_string())?;
            let mut constants = Vec::new();
            let mut stacks = Vec::new();
            for (chip, session) in sessions.iter_mut().enumerate() {
                let constant = if let Some(arena) = &compiled.constants {
                    let (size, fragment) =
                        arena.chip_copy(chip, compiled.chip_count)?;
                    let buffer =
                        allocate_block(session, size, &arena.block.kind)?;
                    if let Some(bytes) = &arena.block.initial
                        && let Some(buffer) = buffer
                    {
                        for (host, device, length) in pairs(&fragment)? {
                            let span = bytes.slice(host, length)?;
                            session
                                .upload_file(
                                    buffer.address + device,
                                    &span.path,
                                    span.offset,
                                    span.length,
                                )
                                .map_err(|error| {
                                    format!(
                                        "{member} constants of chip {chip} at \
                                         {:#x}+{device:#x} from {}+{:#x} ({} \
                                         bytes): {error}",
                                        buffer.address,
                                        span.path.display(),
                                        span.offset,
                                        span.length
                                    )
                                })?;
                        }
                    }
                    buffer
                } else {
                    None
                };
                constants.push(constant);
                stacks.push(
                    compiled
                        .stacks
                        .iter()
                        .enumerate()
                        .map(|(index, stack)| {
                            stack_pool[chip][&(index, stack.block.kind.clone())]
                        })
                        .collect(),
                );
            }
            let mut tasks = Vec::new();
            for image in &compiled.tasks {
                let session = &mut sessions[image.chip];
                let program = session
                    .allocate(image.bytes.length, image.load_alignment)
                    .map_err(|error| {
                        format!(
                            "{member} program of {} bytes: {error}",
                            image.bytes.length
                        )
                    })?;
                session
                    .upload_file(
                        program.address,
                        &image.bytes.path,
                        image.bytes.offset,
                        image.bytes.length,
                    )
                    .map_err(|error| {
                        format!("{member} program upload: {error}")
                    })?;
                let entry_offset = u32::try_from(image.entry_offset)
                    .map_err(|error| error.to_string())?;
                session
                    .load_task(
                        image.cluster,
                        task_id,
                        program.address,
                        u32::try_from(image.actual_bytes)
                            .map_err(|error| error.to_string())?,
                        entry_offset,
                    )
                    .map_err(|error| {
                        format!(
                            "{member} task {task_id} of {} bytes on PE group \
                             {}: {error}",
                            image.actual_bytes, image.cluster
                        )
                    })?;
                tasks.push(ResidentTask {
                    chip: image.chip,
                    group: image.cluster,
                    task_id,
                });
            }
            let fallback_blocks =
                vec![vec![None; compiled.io_blocks.len()]; sessions.len()];
            let input_plans = Arc::new(
                compiled
                    .inputs
                    .iter()
                    .map(|port| {
                        resident_port(&compiled, port, true, &mut known)
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            );
            let output_plans = Arc::new(
                compiled
                    .outputs
                    .iter()
                    .map(|port| {
                        resident_port(&compiled, port, false, &mut known)
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            );
            if ::wasm_direct_core::tracing::enabled!(
                ::wasm_direct_core::tracing::Level::DEBUG
            ) {
                ::wasm_direct_core::tracing::debug!(
                    "Polytime resident layout stage={} inputs={:?} outputs={:?}",
                    stages.len(),
                    input_plans
                        .iter()
                        .map(|plan| (
                            plan.layout.size,
                            plan.layout.shared,
                            plan.binding.block_index
                        ))
                        .collect::<Vec<_>>(),
                    output_plans
                        .iter()
                        .map(|plan| (
                            plan.layout.size,
                            plan.layout.shared,
                            plan.binding.block_index
                        ))
                        .collect::<Vec<_>>()
                );
            }
            let compiled_inputs = compiled.inputs.len();
            stages.push(ResidentStage {
                compiled,
                tasks,
                constants,
                stacks,
                fallback_blocks,
                active_blocks: Vec::new(),
                active_inputs: Vec::new(),
                unchanged_inputs: Vec::new(),
                quiet: None,
                edges: None,
                kept: vec![None; compiled_inputs],
                occupied: None,
                split: None,
                input_plans,
                output_plans,
            });
        }
        let workers = rayon::ThreadPoolBuilder::new()
            .num_threads(sessions.len())
            .thread_name(|index| format!("rngd-{index}"))
            .build()
            .map_err(|error| error.to_string())?;
        // Write faults reach the watch as they happen, so an unwritten call
        // walks no page; a process without the full userfaultfd walks the
        // pages of its read-only inputs each call.
        let watch = WriteWatch::open_notified().or_else(|notified| {
            ::wasm_direct_core::tracing::info!("Polytime resident write watch: {notified}; read-only inputs take a page walk each call");
            WriteWatch::open()
        }).map_err(|error| {
            ::wasm_direct_core::tracing::warn!("Polytime resident write watch: {error}; read-only inputs compare host bytes on each call");
        }).ok();
        Ok(Self {
            stages,
            sessions,
            workers,
            tensors: BTreeMap::new(),
            spare: Vec::new(),
            generations: BTreeMap::new(),
            host_contents: BTreeMap::new(),
            compared_inputs: BTreeSet::new(),
            whole_outputs: BTreeSet::new(),
            zeroes,
            zero_buffers,
            timing: (crate::offload::settings().resident_timing
                || ::wasm_direct_core::tracing::enabled!(
                    ::wasm_direct_core::tracing::Level::DEBUG
                ))
            .then(ResidentTiming::default),
            watch,
            hot: BTreeMap::new(),
            hot_version: 0,
            edge_contents: BTreeMap::new(),
            kept: BTreeSet::new(),
            kept_epoch: 0,
            moved: Moved::default(),
        })
    }

    /// The profile pairs the lead PE of each chip's first group holds: every
    /// stage's pair and, under layout `profile` "kinds", each program's,
    /// named by the slot the compile log gives them.
    fn report_profile(&self) {
        use crate::consts::compiler::descriptor::{PROFILE_BASE, PROFILE_END};
        for (chip, session) in self.sessions.iter().enumerate() {
            let Some(lead) = session
                .group_mask(0)
                .and_then(|mask| u8::try_from(mask.trailing_zeros()).ok())
            else {
                continue;
            };
            let pairs =
                super::pe_window::PeWindow::open(session).and_then(|window| {
                    window.profile(lead, PROFILE_BASE, PROFILE_END)
                });
            match pairs {
                Ok(pairs) => ::wasm_direct_core::tracing::info!(
                    "Polytime stage profile chip={chip} pe={lead} {}",
                    pairs
                        .iter()
                        .map(|(slot, count, ticks)| format!(
                            "{slot:#x}={count}/{ticks}"
                        ))
                        .collect::<Vec<_>>()
                        .join(" ")
                ),
                Err(error) => ::wasm_direct_core::tracing::info!(
                    "Polytime stage profile chip={chip}: {error}"
                ),
            }
        }
    }

    /// Host-to-device bytes the calls moved so far.
    pub(crate) fn moved(&self) -> Moved {
        self.moved
    }

    /// Complete every queued task run of every chip.
    /// Complete every queued device call; the programs the finished work ran
    /// most keep their PE cache places for the next one.
    pub(crate) fn flush(&mut self) -> Result<(), String> {
        for session in &mut self.sessions {
            session.note_flush(4);
            session.flush_runs().map_err(|error| error.to_string())?;
            session
                .place_programs()
                .map_err(|error| error.to_string())?;
        }
        Ok(())
    }

    /// Drop the host records of every tensor identity `released` selects.
    /// Their device allocations stay with the program's sessions.
    pub(crate) fn release(&mut self, released: &dyn Fn(u64) -> bool) {
        self.kept_epoch += 1;
        self.tensors.retain(|&identity, _| !released(identity));
        self.generations.retain(|&identity, _| !released(identity));
        self.host_contents
            .retain(|&identity, _| !released(identity));
    }

    pub(crate) fn can_reuse_device_input(
        &self,
        stage_ordinal: usize,
        port_ordinal: usize,
        identity: u64,
        active_bytes: u64,
    ) -> bool {
        let Some(stage) = self.stages.get(stage_ordinal) else {
            return false;
        };
        let Some(plan) = stage.input_plans.get(port_ordinal) else {
            return false;
        };
        if identity == 0 || !plan.reusable {
            return false;
        }
        let generation = self.generations.get(&identity).copied().unwrap_or(0);
        self.tensors
            .get(&identity)
            .into_iter()
            .flatten()
            .any(|allocation| {
                allocation.initialized
                    && allocation.output_padding
                    && allocation.generation == generation
                    && allocation.buffers[allocation.current]
                        .iter()
                        .all(|buffer| buffer.size >= plan.layout.size)
                    && allocation
                        .layout
                        .covers_prefix(&plan.layout, active_bytes)
            })
    }

    /// Stage `stage_ordinal` writes every byte of output port
    /// `port_ordinal`: its fresh allocations take no clearing.
    pub(crate) fn mark_whole_output(
        &mut self,
        stage_ordinal: usize,
        port_ordinal: usize,
    ) {
        self.whole_outputs.insert((stage_ordinal, port_ordinal));
    }

    /// The guest returns `identity`'s bytes to its allocator: its device
    /// buffers join the spare ones a later tensor takes.
    pub(crate) fn retire(&mut self, identity: u64) {
        if identity == 0 {
            return;
        }
        touch(&self.kept, &mut self.kept_epoch, identity);
        for allocation in self.tensors.remove(&identity).into_iter().flatten() {
            for buffers in allocation.buffers {
                self.spare.push((allocation.layout.shared, buffers));
            }
        }
        self.generations.remove(&identity);
        self.host_contents.remove(&identity);
    }

    /// The guest replaces `identity`'s bytes: its device allocations stop
    /// standing for them and its host record goes.
    pub(crate) fn invalidate(&mut self, identity: u64) {
        if identity == 0 {
            return;
        }
        touch(&self.kept, &mut self.kept_epoch, identity);
        let generation = self.generations.entry(identity).or_default();
        *generation = generation.wrapping_add(1);
        self.host_contents.remove(&identity);
    }

    /// Whether a mutable input's device allocation of this stage's layout
    /// holds the identity's latest generation, as an earlier call left it.
    pub(crate) fn can_reuse_mutable_input(
        &self,
        stage_ordinal: usize,
        port_ordinal: usize,
        identity: u64,
    ) -> bool {
        let Some(plan) = self
            .stages
            .get(stage_ordinal)
            .and_then(|stage| stage.input_plans.get(port_ordinal))
        else {
            return false;
        };
        if identity == 0 || !plan.reusable {
            return false;
        }
        let generation = self.generations.get(&identity).copied().unwrap_or(0);
        self.tensors
            .get(&identity)
            .into_iter()
            .flatten()
            .any(|allocation| {
                allocation.initialized
                    && allocation.generation == generation
                    && allocation.layout.accepts(&plan.layout)
            })
    }

    /// Carry a mutable input's latest device rows from the allocation of
    /// another layout into this stage's layout on the device: the new layout
    /// places every byte of the old one at the same device offset, so one
    /// device copy moves the old allocation and the rest of the new one reads
    /// as zero. Answers whether the stage's layout now holds the rows.
    pub(crate) fn relayout_mutable_input(
        &mut self,
        stage_ordinal: usize,
        port_ordinal: usize,
        identity: u64,
    ) -> Result<bool, String> {
        let Some(plan) = self
            .stages
            .get(stage_ordinal)
            .and_then(|stage| stage.input_plans.get(port_ordinal))
        else {
            return Ok(false);
        };
        if identity == 0 || !plan.reusable {
            return Ok(false);
        }
        let layout = plan.layout.clone();
        let generation = self.generations.get(&identity).copied().unwrap_or(0);
        let Some((source, buffers, output_padding, zero_tail_after)) = self
            .tensors
            .get(&identity)
            .and_then(|list| {
                list.iter().find(|allocation| {
                    allocation.initialized
                        && allocation.generation == generation
                })
            })
            .map(|allocation| {
                (
                    allocation.layout.clone(),
                    allocation.buffers[allocation.current].clone(),
                    allocation.output_padding,
                    allocation.zero_tail_after,
                )
            })
        else {
            return Ok(false);
        };
        if source.accepts(&layout) {
            return Ok(true);
        }
        if source.size > layout.size
            || source.shared != layout.shared
            || !layout.covers_prefix(&source, source.size)
        {
            return Ok(false);
        }
        let target = tensor_allocation(
            &mut self.tensors,
            &mut self.sessions,
            &mut self.spare,
            identity,
            &layout,
        )?;
        let destinations = target.buffers[target.current].clone();
        for (chip, (from, into)) in
            buffers.iter().zip(&destinations).enumerate()
        {
            let zero = self.zero_buffers[chip].ok_or("resident zero buffer")?;
            let mut copies = vec![(from.address, into.address, source.size)];
            clear_chunks(
                &mut copies,
                zero,
                into.address + source.size,
                layout.size - source.size,
            );
            self.sessions[chip]
                .copy_hbm_many(&copies)
                .map_err(|error| error.to_string())?;
        }
        touch(&self.kept, &mut self.kept_epoch, identity);
        let target = tensor_allocation(
            &mut self.tensors,
            &mut self.sessions,
            &mut self.spare,
            identity,
            &layout,
        )?;
        target.initialized = true;
        target.generation = generation;
        target.output_padding = output_padding;
        target.zero_tail_after = zero_tail_after;
        Ok(true)
    }

    /// Whether two input ports keep one tensor in the same device layout, so
    /// rows one wrote in place are the rows the other reads.
    pub(crate) fn input_layouts_agree(
        &self,
        stage: usize,
        port: usize,
        other_stage: usize,
        other_port: usize,
    ) -> bool {
        let plan = |stage: usize, port: usize| {
            self.stages
                .get(stage)
                .and_then(|stage| stage.input_plans.get(port))
        };
        plan(stage, port)
            .zip(plan(other_stage, other_port))
            .is_some_and(|(left, right)| left.layout.accepts(&right.layout))
    }

    /// Bring `[offset, offset + length)` of a mutable input's public bytes from
    /// the device allocation the stage's layout names into `bytes`.
    pub(crate) fn download_input_range(
        &mut self,
        stage_ordinal: usize,
        port_ordinal: usize,
        identity: u64,
        bytes: &mut [u8],
        offset: u64,
        length: u64,
    ) -> Result<(), String> {
        let start =
            usize::try_from(offset).map_err(|error| error.to_string())?;
        let count =
            usize::try_from(length).map_err(|error| error.to_string())?;
        let end = start
            .checked_add(count)
            .ok_or("resident input range extent")?;
        if end > bytes.len() {
            return Err("resident input range exceeds public bytes".into());
        }
        if count == 0 {
            return Ok(());
        }
        let started = self.timing.as_ref().map(|_| Instant::now());
        let stage = self
            .stages
            .get(stage_ordinal)
            .ok_or("resident input stage ordinal")?;
        let plan = stage
            .input_plans
            .get(port_ordinal)
            .ok_or("resident input ordinal")?;
        let allocation = self
            .tensors
            .get(&identity)
            .into_iter()
            .flatten()
            .find(|allocation| {
                allocation.initialized
                    && allocation.layout.accepts(&plan.layout)
            })
            .ok_or("resident input range requires its device allocation")?;
        let buffers = allocation.buffers[allocation.current].clone();
        let mut downloads = Vec::with_capacity(self.sessions.len());
        for (chip, session) in self.sessions.iter().enumerate() {
            let selected = clip_host_spans(
                &plan.downloads[chip],
                &[(offset, length)],
                plan.ordered_downloads[chip],
            )?;
            let mut transfers = Vec::new();
            host_transfers(
                session,
                buffers[chip],
                plan.binding.offset,
                &selected,
                &[],
                Some(&mut *bytes),
                true,
                &mut transfers,
            )?;
            downloads.push(transfers);
        }
        let disjoint = plan.disjoint_downloads;
        if disjoint {
            sessions_parallel(
                &self.workers,
                &mut self.sessions,
                |chip, session| {
                    submit_transfers(
                        session,
                        DmaDirection::DeviceToHost,
                        &downloads[chip],
                    )
                },
            )?;
        } else {
            for (session, transfers) in self.sessions.iter_mut().zip(&downloads)
            {
                submit_transfers(
                    session,
                    DmaDirection::DeviceToHost,
                    transfers,
                )?;
            }
        }
        // The host record follows the bytes the device now gave back.
        if let Some(contents) = self
            .host_contents
            .get_mut(&identity)
            .filter(|contents| contents.len() >= end)
        {
            contents[start..end].copy_from_slice(&bytes[start..end]);
        }
        if let (Some(timing), Some(started)) = (&mut self.timing, started) {
            let elapsed = started.elapsed();
            timing.outputs += elapsed;
            timing.total += elapsed;
        }
        Ok(())
    }

    /// Bring every piece back from its device allocation in one submission
    /// per chip.
    pub(crate) fn download_pieces(
        &mut self,
        pieces: &[HeldPiece<'_>],
    ) -> Result<(), String> {
        if pieces.is_empty() {
            return Ok(());
        }
        let started = self.timing.as_ref().map(|_| Instant::now());
        let mut downloads = vec![Vec::new(); self.sessions.len()];
        let mut disjoint = true;
        for piece in pieces {
            let start = usize::try_from(piece.offset)
                .map_err(|error| error.to_string())?;
            let count = usize::try_from(piece.length)
                .map_err(|error| error.to_string())?;
            let end =
                start.checked_add(count).ok_or("resident piece extent")?;
            if end > piece.size {
                return Err("resident piece exceeds public bytes".into());
            }
            if count == 0 {
                continue;
            }
            let stage = self
                .stages
                .get(piece.stage)
                .ok_or("resident piece stage ordinal")?;
            let (plan, buffers) = if piece.input {
                let plan = stage
                    .input_plans
                    .get(piece.port)
                    .ok_or("resident input ordinal")?;
                let buffers = self
                    .tensors
                    .get(&piece.identity)
                    .into_iter()
                    .flatten()
                    .find(|allocation| {
                        allocation.initialized
                            && allocation.layout.accepts(&plan.layout)
                    })
                    .map(|allocation| {
                        allocation.buffers[allocation.current].clone()
                    })
                    .ok_or(
                        "resident input range requires its device allocation",
                    )?;
                (plan, buffers)
            } else {
                let plan = stage
                    .output_plans
                    .get(piece.port)
                    .ok_or("resident output ordinal")?;
                let generation =
                    self.generations.get(&piece.identity).copied().unwrap_or(0);
                let buffers = self
                    .tensors
                    .get(&piece.identity)
                    .into_iter()
                    .flatten()
                    .find(|allocation| {
                        piece.identity != 0
                            && allocation.initialized
                            && allocation.generation == generation
                            && allocation.layout.accepts(&plan.layout)
                    })
                    .map(|allocation| {
                        allocation.buffers[allocation.current].clone()
                    })
                    .ok_or(
                        "resident output range requires its device allocation",
                    )?;
                (unsafe { piece.host() })[start..end].fill(0);
                (plan, buffers)
            };
            disjoint &= plan.disjoint_downloads;
            for (chip, session) in self.sessions.iter().enumerate() {
                let selected = clip_host_spans(
                    &plan.downloads[chip],
                    &[(piece.offset, piece.length)],
                    plan.ordered_downloads[chip],
                )?;
                host_transfers(
                    session,
                    buffers[chip],
                    plan.binding.offset,
                    &selected,
                    &[],
                    Some(unsafe { piece.host() }),
                    true,
                    &mut downloads[chip],
                )?;
            }
        }
        if let Some(timing) = &mut self.timing {
            let spans = downloads.iter().map(Vec::len).sum::<usize>();
            for transfer in downloads
                .iter()
                .flatten()
                .filter(|transfer| transfer.len >= 65536)
            {
                if timing.download_spans < 64 {
                    timing.download_spans += 1;
                    ::wasm_direct_core::tracing::info!(
                        "Polytime resident download host={:#x} bytes={} spans={spans}",
                        transfer.dst,
                        transfer.len
                    );
                }
            }
        }
        if disjoint {
            sessions_parallel(
                &self.workers,
                &mut self.sessions,
                |chip, session| {
                    submit_transfers(
                        session,
                        DmaDirection::DeviceToHost,
                        &downloads[chip],
                    )
                },
            )?;
        } else {
            for (session, transfers) in self.sessions.iter_mut().zip(&downloads)
            {
                submit_transfers(
                    session,
                    DmaDirection::DeviceToHost,
                    transfers,
                )?;
            }
        }
        for piece in pieces.iter() {
            let (start, end) = (
                piece.offset as usize,
                (piece.offset + piece.length) as usize,
            );
            if piece.input {
                // The host record follows the bytes the device now gave back.
                if let Some(contents) = self
                    .host_contents
                    .get_mut(&piece.identity)
                    .filter(|contents| contents.len() >= end)
                {
                    contents[start..end].copy_from_slice(
                        &(unsafe { piece.host() })[start..end],
                    );
                }
            } else {
                self.host_contents.remove(&piece.identity);
            }
        }
        if let (Some(timing), Some(started)) = (&mut self.timing, started) {
            let elapsed = started.elapsed();
            timing.outputs += elapsed;
            timing.total += elapsed;
        }
        Ok(())
    }

    /// Whether a host-updated input's device copy holds the identity's
    /// latest generation in this stage's layout: an unchanged call uploads
    /// nothing and reads no host byte.
    /// Whether the last call of the stage met the port's host bytes equal to
    /// the call before's.
    pub(crate) fn input_unchanged(
        &self,
        stage_ordinal: usize,
        port_ordinal: usize,
    ) -> bool {
        self.stages
            .get(stage_ordinal)
            .and_then(|stage| stage.unchanged_inputs.get(port_ordinal))
            .copied()
            .unwrap_or(false)
    }

    /// Whether an initialized device tensor of the port's layout holds
    /// `identity` at its latest generation.
    pub(crate) fn holds_input(
        &self,
        stage_ordinal: usize,
        port_ordinal: usize,
        identity: u64,
    ) -> bool {
        let Some(plan) = self
            .stages
            .get(stage_ordinal)
            .and_then(|stage| stage.input_plans.get(port_ordinal))
        else {
            return false;
        };
        let generation = self.generations.get(&identity).copied().unwrap_or(0);
        identity != 0
            && plan.reusable
            && self.tensors.get(&identity).is_some_and(|layouts| {
                layouts.iter().any(|allocation| {
                    allocation.initialized
                        && allocation.generation == generation
                        && allocation.layout.accepts(&plan.layout)
                })
            })
    }

    pub(crate) fn input_current(
        &self,
        stage_ordinal: usize,
        port_ordinal: usize,
        identity: u64,
        bytes: u64,
    ) -> bool {
        let Some(plan) = self
            .stages
            .get(stage_ordinal)
            .and_then(|stage| stage.input_plans.get(port_ordinal))
        else {
            return false;
        };
        if identity == 0
            || !plan.reusable
            || self
                .host_contents
                .get(&identity)
                .is_none_or(|contents| contents.len() as u64 != bytes)
        {
            return false;
        }
        let generation = self.generations.get(&identity).copied().unwrap_or(0);
        let Some(layouts) = self.tensors.get(&identity) else {
            return false;
        };
        // The two selections `execute_inner` makes for a host-updated input:
        // an earlier output's allocation, else the allocation of this layout.
        layouts.iter().any(|allocation| {
            allocation.initialized
                && allocation.generation == generation
                && allocation.buffers[allocation.current]
                    .iter()
                    .all(|buffer| buffer.size >= plan.layout.size)
                && allocation.output_padding
                && allocation.layout.covers_prefix(&plan.layout, bytes)
        }) || {
            let shared = !plan.layout.shared
                && layouts.iter().any(|allocation| {
                    allocation.initialized
                        && allocation.output_padding
                        && allocation.layout.shared
                        && allocation.generation == generation
                        && allocation.layout.covers_prefix(&plan.layout, bytes)
                });
            layouts
                .iter()
                .find(|allocation| {
                    allocation.layout.accepts(&plan.layout)
                        && (allocation.layout.shared || !shared)
                })
                .is_some_and(|allocation| {
                    allocation.initialized
                        && allocation.generation == generation
                })
        }
    }

    /// Whether the downloads of output `port_ordinal` of `stage_ordinal`
    /// write every byte of its first `bytes` host bytes.
    pub(crate) fn downloads_cover(
        &self,
        stage_ordinal: usize,
        port_ordinal: usize,
        bytes: u64,
    ) -> bool {
        self.stages
            .get(stage_ordinal)
            .and_then(|stage| stage.output_plans.get(port_ordinal))
            .is_some_and(|plan| plan.covered >= bytes)
    }

    pub(crate) fn can_defer_output(
        &self,
        stage_ordinal: usize,
        port_ordinal: usize,
    ) -> bool {
        self.stages
            .get(stage_ordinal)
            .and_then(|stage| stage.output_plans.get(port_ordinal))
            .is_some_and(|plan| plan.reusable)
    }

    pub(crate) fn output_shares_input_block(
        &self,
        stage_ordinal: usize,
        port_ordinal: usize,
    ) -> bool {
        let Some(stage) = self.stages.get(stage_ordinal) else {
            return true;
        };
        let Some(input) = stage.input_plans.get(port_ordinal) else {
            return true;
        };
        stage.output_plans.iter().any(|output| {
            output.binding.block_index == input.binding.block_index
        })
    }

    pub(crate) fn holds_output(
        &self,
        stage_ordinal: usize,
        port_ordinal: usize,
        identity: u64,
    ) -> bool {
        let Some(stage) = self.stages.get(stage_ordinal) else {
            return false;
        };
        let Some(plan) = stage.output_plans.get(port_ordinal) else {
            return false;
        };
        let block = plan.binding.block_index as usize;
        let generation = self.generations.get(&identity).copied().unwrap_or(0);
        identity != 0
            && plan.reusable
            && self.tensors.get(&identity).into_iter().flatten().any(
                |allocation| {
                    allocation.initialized
                        && allocation.generation == generation
                        && allocation.layout.accepts(&plan.layout)
                        && allocation.buffers[allocation.current]
                            .iter()
                            .enumerate()
                            .all(|(chip, buffer)| {
                                stage
                                    .active_blocks
                                    .get(chip)
                                    .and_then(|blocks| blocks.get(block))
                                    .is_some_and(|active| {
                                        active.address == buffer.address
                                    })
                            })
                },
            )
    }

    pub(crate) fn execute(
        &mut self,
        stage_ordinal: usize,
        inputs: &[InputPort<'_>],
        outputs: &mut [OutputPort<'_>],
    ) -> Result<(), String> {
        self.execute_inner(stage_ordinal, inputs, outputs, None)
    }

    pub(crate) fn execute_and_download(
        &mut self,
        stage_ordinal: usize,
        inputs: &[InputPort<'_>],
        outputs: &mut [OutputPort<'_>],
        targets: &mut [(usize, &mut [u8])],
        ranges: &BTreeMap<usize, Vec<(u64, u64)>>,
    ) -> Result<(), String> {
        self.execute_inner(
            stage_ordinal,
            inputs,
            outputs,
            Some((targets, ranges)),
        )
    }

    fn execute_inner(
        &mut self,
        stage_ordinal: usize,
        inputs: &[InputPort<'_>],
        outputs: &mut [OutputPort<'_>],
        mut completion: Option<Completion<'_, '_, '_>>,
    ) -> Result<(), String> {
        let started = self.timing.as_ref().map(|_| Instant::now());
        let stage = self
            .stages
            .get_mut(stage_ordinal)
            .ok_or("resident stage ordinal")?;
        let input_plans = Arc::clone(&stage.input_plans);
        let output_plans = Arc::clone(&stage.output_plans);
        require_ports(
            inputs.iter().map(|port| port.ordinal),
            stage.compiled.inputs.len(),
        )?;
        require_ports(
            outputs.iter().map(|port| port.ordinal),
            stage.compiled.outputs.len(),
        )?;
        let chips = self.sessions.len();
        let mut blocks =
            vec![vec![None; stage.compiled.io_blocks.len()]; chips];
        let mut uploads = vec![Vec::new(); chips];
        let mut clears = vec![Vec::new(); chips];
        let mut task_clears = vec![Vec::new(); chips];
        let mut occupied = Vec::new();
        // Host writes since each read-only input's last call, observed for
        // the whole call at once.
        let candidates = inputs
            .iter()
            .filter(|input| {
                input.identity != 0
                    && !input.unwritten
                    && input.residency == InputResidency::ReadOnly
                    && input_plans[input.ordinal].reusable
            })
            .map(|input| {
                (
                    input.ordinal,
                    (input.bytes.as_ptr() as u64, input.bytes.len() as u64),
                )
            })
            .collect::<Vec<_>>();
        // The last call's split stands while the hot counts stand.
        let split = match stage.split.take() {
            Some(split)
                if split.version == self.hot_version
                    && split.candidates == candidates =>
            {
                split
            }
            _ => {
                let (mut hot, mut watched, mut counted) =
                    (Vec::new(), Vec::new(), Vec::new());
                for &(ordinal, range) in &candidates {
                    match self.hot.get(&range) {
                        Some(&calls) if calls >= HOT_CALLS => {
                            hot.push((ordinal, range));
                        }
                        calls => {
                            watched.push((ordinal, range));
                            counted.push(calls.is_some());
                        }
                    }
                }
                Split {
                    version: self.hot_version,
                    candidates,
                    hot,
                    watched,
                    counted,
                }
            }
        };
        let (hot, watched) = (&split.hot, &split.watched);
        let ranges =
            watched.iter().map(|(_, range)| *range).collect::<Vec<_>>();
        // A range this stage's last call met unwritten stays unwritten
        // while no run the watch stamped since reaches its pages: the call
        // takes the ranges such a run reached and the ranges the last call
        // met written.
        let runs = match (&self.watch, &stage.quiet) {
            (Some(watch), Some(quiet)) if quiet.ranges == ranges => {
                watch.runs_since(quiet.epoch, QUIET_RUNS)
            }
            _ => None,
        };
        let written = match (&self.watch, runs, &stage.quiet) {
            (Some(watch), Some((runs, _)), Some(quiet)) => {
                let taken = (0..ranges.len())
                    .filter(|&index| {
                        quiet.written[index]
                            || WriteWatch::reaches(&runs, ranges[index])
                    })
                    .collect::<Vec<_>>();
                let mut written = vec![false; ranges.len()];
                if !taken.is_empty() {
                    let answers = watch.take_written_many(
                        &taken
                            .iter()
                            .map(|&index| ranges[index])
                            .collect::<Vec<_>>(),
                    );
                    for (&index, answer) in taken.iter().zip(answers) {
                        written[index] = answer;
                    }
                }
                written
            }
            (Some(watch), ..) => watch.take_written_many(&ranges),
            (None, ..) => vec![true; ranges.len()],
        };
        // Ranges on hot pages compare their bytes there: the watch leaves
        // those pages writable. A range's first comparison records them.
        let mut written = written;
        if let Some(watch) = &self.watch {
            let epoch = watch.hot_epoch();
            if stage.edges.as_ref().is_none_or(|edges| {
                edges.epoch != epoch || edges.ranges != ranges
            }) {
                let parts = watch
                    .hot_parts(&ranges)
                    .into_iter()
                    .filter_map(|(index, parts)| {
                        let ordinal = watched[index].0;
                        let position = inputs
                            .iter()
                            .position(|input| input.ordinal == ordinal)?;
                        Some((index, position, parts))
                    })
                    .collect();
                stage.edges = Some(Edges {
                    epoch,
                    ranges: ranges.clone(),
                    parts,
                });
            }
            for (index, position, parts) in
                stage.edges.iter().flat_map(|edges| &edges.parts)
            {
                let ordinal = watched[*index].0;
                let Some(input) = inputs
                    .get(*position)
                    .filter(|input| input.ordinal == ordinal)
                    .or_else(|| {
                        inputs.iter().find(|input| input.ordinal == ordinal)
                    })
                else {
                    continue;
                };
                let bytes = input.bytes;
                let record =
                    self.edge_contents.entry(ranges[*index]).or_default();
                let total = parts
                    .iter()
                    .map(|&(lo, hi)| (hi - lo) as usize)
                    .sum::<usize>();
                let mut cursor = 0;
                let same = record.len() == total
                    && parts.iter().all(|&(lo, hi)| {
                        let (lo, hi) = (lo as usize, hi as usize);
                        let held = &record[cursor..cursor + hi - lo];
                        cursor += hi - lo;
                        held == &bytes[lo..hi]
                    });
                if !same {
                    written[*index] |= record.len() == total;
                    record.clear();
                    for &(lo, hi) in parts {
                        record.extend_from_slice(
                            &bytes[lo as usize..hi as usize],
                        );
                    }
                }
            }
        }
        // The watch protects again the written pages of the ranges this
        // call met unwritten.
        if let Some(watch) = &self.watch
            && stage.quiet.as_ref().is_none_or(|quiet| {
                quiet.ranges != ranges || quiet.written != written
            })
        {
            watch.live(stage_ordinal, &ranges, &written);
        }
        stage.quiet =
            self.watch
                .as_ref()
                .and_then(WriteWatch::epoch)
                .map(|epoch| Quiet {
                    epoch,
                    ranges: ranges.clone(),
                    written: written.clone(),
                });
        let mut watched_written = vec![false; stage.compiled.inputs.len()];
        for ((&(ordinal, range), written), &counted) in
            watched.iter().zip(written).zip(&split.counted)
        {
            watched_written[ordinal] = written;
            if written && range.1 <= HOT_BYTES {
                let calls = self.hot.entry(range).or_default();
                *calls += 1;
                self.hot_version += 1;
                if *calls == HOT_CALLS
                    && let Some(watch) = &self.watch
                {
                    watch.release(range);
                }
            } else if counted {
                self.hot.remove(&range);
                self.hot_version += 1;
            }
        }
        for &(ordinal, _) in hot {
            watched_written[ordinal] = true;
        }
        stage.split = Some(split);
        let written = watched_written;
        let mut cleared = Vec::new();
        let mut unchanged = vec![false; stage.compiled.inputs.len()];
        let mut upload_marks = vec![0; chips];
        for input in inputs {
            // A read-only input the watch met unwritten binds the buffers its
            // last call bound while no change reached its identity.
            if !written[input.ordinal]
                && input.residency == InputResidency::ReadOnly
                && !input.zero_padded_prefix
                && let Some(Some(kept)) = stage.kept.get(input.ordinal)
                && kept.epoch == self.kept_epoch
                && kept.identity == input.identity
                && kept.bytes
                    == (input.bytes.as_ptr() as u64, input.bytes.len())
            {
                if chips == 1 {
                    bind_block(&mut blocks[0][kept.block], kept.buffer)?;
                    occupied.push((0, kept.buffer.address));
                    continue;
                }
                for (chip, buffer) in kept.buffers.iter().enumerate() {
                    bind_block(&mut blocks[chip][kept.block], *buffer)?;
                    occupied.push((chip, buffer.address));
                }
                continue;
            }
            let input_started = started.map(|_| Instant::now());
            for (mark, chip) in upload_marks.iter_mut().zip(&uploads) {
                *mark = chip.len();
            }
            let plan = &input_plans[input.ordinal];
            let mutable_prefix = input.zero_padded_prefix;
            let binding = &plan.binding;
            let block_index = usize::try_from(binding.block_index)
                .map_err(|error| error.to_string())?;
            let layout = &plan.layout;
            let reusable = input.identity != 0 && plan.reusable;
            // A read-only input whose host bytes were written since its last
            // call joins the host-updated comparison. Its first call uploads
            // it whole and keeps no host copy.
            let residency = if written[input.ordinal]
                && self.tensors.get(&input.identity).is_some_and(|layouts| {
                    layouts.iter().any(|allocation| allocation.initialized)
                }) {
                InputResidency::HostUpdated
            } else {
                input.residency
            };
            let (buffers, upload, clear_padding, initialize, previous_prefix) =
                if reusable {
                    let generation =
                        self.generations.entry(input.identity).or_default();
                    if matches!(
                        residency,
                        InputResidency::HostUpdated | InputResidency::Mutable
                    ) {
                        if let Some(timing) = &mut self.timing
                            && !input.unwritten
                        {
                            let compared = input.changed.map_or(
                                input.bytes.len() as u64,
                                |ranges| {
                                    ranges
                                        .iter()
                                        .map(|&(start, end)| end - start)
                                        .sum()
                                },
                            );
                            timing.compared_bytes += compared;
                            *timing
                                .compared
                                .entry((stage_ordinal, input.ordinal))
                                .or_default() += compared;
                        }
                        self.compared_inputs.insert(input.identity);
                        let contents = self
                            .host_contents
                            .entry(input.identity)
                            .or_default();
                        let common = contents.len().min(input.bytes.len());
                        let same = if input.unwritten
                            && contents.len() == input.bytes.len()
                        {
                            true
                        } else if let Some(ranges) = input
                            .changed
                            .filter(|_| contents.len() == input.bytes.len())
                        {
                            ranges.iter().all(|&(start, end)| {
                                let (start, end) = (
                                    start as usize,
                                    (end as usize).min(input.bytes.len()),
                                );
                                start >= end
                                    || contents[start..end]
                                        == input.bytes[start..end]
                            })
                        } else if mutable_prefix {
                            contents[..common] == input.bytes[..common]
                                && contents[common..]
                                    .iter()
                                    .chain(&input.bytes[common..])
                                    .all(|&byte| byte == 0)
                        } else {
                            contents.as_slice() == input.bytes
                        };
                        if !same {
                            *generation = generation
                                .checked_add(1)
                                .ok_or("resident tensor generation")?;
                            touch(
                                &self.kept,
                                &mut self.kept_epoch,
                                input.identity,
                            );
                        }
                        unchanged[input.ordinal] = same && !contents.is_empty();
                        if !same || contents.len() != input.bytes.len() {
                            contents.clear();
                            contents.extend_from_slice(input.bytes);
                        }
                    }
                    let generation = *generation;
                    let resident_view = if matches!(
                        residency,
                        InputResidency::HostUpdated
                            | InputResidency::DeviceResident
                            | InputResidency::DeviceResidentMutable
                    ) {
                        // A device-resident mutable input is the allocation an
                        // earlier call of the same layout wrote in place.
                        let mutable =
                            residency == InputResidency::DeviceResidentMutable;
                        self.tensors.get(&input.identity).and_then(|layouts| {
                            layouts.iter().find(|allocation| {
                                allocation.initialized
                                    && allocation.generation == generation
                                    && allocation.buffers[allocation.current]
                                        .iter()
                                        .all(|buffer| {
                                            buffer.size >= layout.size
                                        })
                                    && if mutable {
                                        allocation.layout.accepts(layout)
                                    } else {
                                        allocation.output_padding
                                            && allocation.layout.covers_prefix(
                                                layout,
                                                input.bytes.len() as u64,
                                            )
                                    }
                            })
                        })
                    } else {
                        None
                    };
                    if matches!(
                        residency,
                        InputResidency::DeviceResident
                            | InputResidency::DeviceResidentMutable
                    ) && resident_view.is_none()
                    {
                        return Err("resident input requires matching device tensor layout".into());
                    }
                    if let Some(allocation) = resident_view {
                        // Mutable state clears an output's padding once; later
                        // calls keep extending the same zeroed tail.
                        if residency == InputResidency::DeviceResidentMutable
                            && mutable_prefix
                            && allocation.output_padding
                        {
                            cleared.push((input.identity, input.ordinal));
                        }
                        (
                            allocation.buffers[allocation.current].clone(),
                            false,
                            mutable_prefix && allocation.output_padding,
                            false,
                            allocation.zero_tail_after,
                        )
                    } else {
                        let storage_layout = if !layout.shared
                            && residency == InputResidency::HostUpdated
                            && self
                                .tensors
                                .get(&input.identity)
                                .into_iter()
                                .flatten()
                                .any(|allocation| {
                                    allocation.initialized
                                        && allocation.output_padding
                                        && allocation.layout.shared
                                        && allocation.generation == generation
                                        && allocation.layout.covers_prefix(
                                            layout,
                                            input.bytes.len() as u64,
                                        )
                                }) {
                            let mut storage_layout = layout.clone();
                            storage_layout.shared = true;
                            Some(storage_layout)
                        } else {
                            None
                        };
                        let allocation = tensor_allocation(
                            &mut self.tensors,
                            &mut self.sessions,
                            &mut self.spare,
                            input.identity,
                            storage_layout.as_ref().unwrap_or(layout),
                        )?;
                        let initialize = !allocation.initialized;
                        let upload =
                            initialize || allocation.generation != generation;
                        let clear_padding =
                            mutable_prefix && allocation.output_padding;
                        let previous_prefix = if allocation.output_padding {
                            None
                        } else {
                            allocation.zero_tail_after
                        };
                        let buffers =
                            allocation.buffers[allocation.current].clone();
                        allocation.initialized = true;
                        allocation.generation = generation;
                        allocation.output_padding = false;
                        allocation.zero_tail_after =
                            mutable_prefix.then_some(input.bytes.len() as u64);
                        (
                            buffers,
                            upload,
                            clear_padding,
                            initialize,
                            previous_prefix,
                        )
                    }
                } else {
                    (
                        fallback(stage, &mut self.sessions, block_index)?,
                        true,
                        false,
                        true,
                        None,
                    )
                };
            if reusable
                && residency == InputResidency::ReadOnly
                && !written[input.ordinal]
                && !mutable_prefix
                && !upload
                && !initialize
                && let Some(slot) = stage.kept.get_mut(input.ordinal)
            {
                *slot = Some(Kept {
                    identity: input.identity,
                    bytes: (input.bytes.as_ptr() as u64, input.bytes.len()),
                    epoch: self.kept_epoch,
                    block: block_index,
                    buffer: buffers[0],
                    buffers: buffers.clone(),
                });
                self.kept.insert(input.identity);
            }
            for chip in 0..chips {
                bind_block(&mut blocks[chip][block_index], buffers[chip])?;
                occupied.push((chip, buffers[chip].address));
                let initialize_padding = initialize && plan.padding[chip];
                if (upload && mutable_prefix)
                    || clear_padding
                    || initialize_padding
                {
                    let zero_size = if mutable_prefix || clear_padding {
                        layout.size
                    } else {
                        layout.size.min(4 << 20)
                    };
                    let size = usize::try_from(zero_size)
                        .map_err(|error| error.to_string())?;
                    if self.zeroes.len() < size {
                        self.zeroes.resize(size, 0);
                        for page in self.zeroes.chunks_mut(4096) {
                            // Commit each DMA source page during resident
                            // preparation.
                            unsafe {
                                page.as_mut_ptr().write_volatile(0);
                            }
                        }
                    }
                    if self.zero_buffers[chip]
                        .is_none_or(|buffer| buffer.size < size as u64)
                    {
                        let buffer = self.sessions[chip]
                            .allocate(size as u64, 256)
                            .map_err(|error| error.to_string())?;
                        self.sessions[chip]
                            .upload(buffer.address, &self.zeroes[..size])
                            .map_err(|error| error.to_string())?;
                        self.zero_buffers[chip] = Some(buffer);
                    }
                    let zero = self.zero_buffers[chip].unwrap();
                    let padding_clears = if upload {
                        &mut clears[chip]
                    } else {
                        &mut task_clears[chip]
                    };
                    if upload {
                        if let Some(previous) = previous_prefix
                            .filter(|_| mutable_prefix && !initialize)
                        {
                            let current = input.bytes.len() as u64;
                            if current < previous {
                                for &(host, device, length) in
                                    &plan.transfers[chip]
                                {
                                    let begin = host.max(current);
                                    let end = host
                                        .checked_add(length)
                                        .ok_or("resident prefix end")?
                                        .min(previous);
                                    if begin < end {
                                        let destination = buffers[chip].address
                                            + binding.offset
                                            + device
                                            + begin
                                            - host;
                                        clear_chunks(
                                            padding_clears,
                                            zero,
                                            destination,
                                            end - begin,
                                        );
                                    }
                                }
                            }
                        } else {
                            clear_chunks(
                                padding_clears,
                                zero,
                                buffers[chip].address,
                                layout.size,
                            );
                        }
                    } else {
                        let mut active = Vec::new();
                        for &(host, device, length) in &plan.transfers[chip] {
                            if host < input.bytes.len() as u64 {
                                let length =
                                    length.min(input.bytes.len() as u64 - host);
                                let begin = binding
                                    .offset
                                    .checked_add(device)
                                    .ok_or("resident padding start")?;
                                let end = begin
                                    .checked_add(length)
                                    .ok_or("resident padding end")?;
                                if end > layout.size {
                                    return Err("resident padding requires a complete device span".into());
                                }
                                active.push((begin, end));
                            }
                        }
                        active.sort_unstable();
                        let mut cursor = 0;
                        for (begin, end) in active {
                            if begin > cursor {
                                clear_chunks(
                                    padding_clears,
                                    zero,
                                    buffers[chip].address + cursor,
                                    begin - cursor,
                                );
                            }
                            cursor = cursor.max(end);
                        }
                        if cursor < layout.size {
                            clear_chunks(
                                padding_clears,
                                zero,
                                buffers[chip].address + cursor,
                                layout.size - cursor,
                            );
                        }
                    }
                }
                if upload {
                    host_transfers(
                        &self.sessions[chip],
                        buffers[chip],
                        binding.offset,
                        &plan.transfers[chip],
                        input.bytes,
                        None,
                        mutable_prefix,
                        &mut uploads[chip],
                    )?;
                }
            }
            if let Some(input_started) = input_started
                && input_started.elapsed() >= Duration::from_micros(200)
                && ::wasm_direct_core::tracing::enabled!(
                    ::wasm_direct_core::tracing::Level::TRACE
                )
            {
                ::wasm_direct_core::tracing::trace!(
                    "Polytime resident input stage={stage_ordinal} port={} bytes={} residency={:?} unwritten={} us={}",
                    input.ordinal,
                    input.bytes.len(),
                    input.residency,
                    input.unwritten,
                    input_started.elapsed().as_micros()
                );
            }
            let moved: u64 = uploads
                .iter()
                .zip(&upload_marks)
                .flat_map(|(chip, &mark)| &chip[mark..])
                .map(|transfer: &DmaTransfer| transfer.len)
                .sum();
            if input.residency == InputResidency::ReadOnly {
                self.moved.read_only += moved;
            } else {
                self.moved.other += moved;
            }
            if let Some(timing) = &mut self.timing {
                if input.bytes.len() <= 512
                    && ::wasm_direct_core::tracing::enabled!(
                        ::wasm_direct_core::tracing::Level::TRACE
                    )
                {
                    ::wasm_direct_core::tracing::trace!(
                        "Polytime trace call={} stage={} port={} id={:x} at={:x} len={} res={:?} written={:?} moved={} gen={}",
                        timing.calls,
                        stage_ordinal,
                        input.ordinal,
                        input.identity,
                        input.bytes.as_ptr() as u64,
                        input.bytes.len(),
                        residency,
                        written[input.ordinal],
                        moved,
                        self.generations
                            .get(&input.identity)
                            .copied()
                            .unwrap_or(0)
                    );
                }
                if moved > 0 {
                    let entry = timing
                        .ports
                        .entry((stage_ordinal, input.ordinal, residency as u8))
                        .or_default();
                    entry.0 += 1;
                    entry.1 += moved;
                }
            }
        }
        let inputs_at = started.map(|_| Instant::now());
        for (identity, ordinal) in cleared {
            touch(&self.kept, &mut self.kept_epoch, identity);
            let layout = &input_plans[ordinal].layout;
            if let Some(allocation) =
                self.tensors.get_mut(&identity).and_then(|layouts| {
                    layouts.iter_mut().find(|allocation| {
                        allocation.initialized
                            && allocation.layout.accepts(layout)
                    })
                })
            {
                allocation.output_padding = false;
            }
        }
        // The bound buffers of the stage's last call stand sorted while this
        // call binds the same ones.
        match &stage.occupied {
            Some((bound, sorted)) if *bound == occupied => {
                occupied.clone_from(sorted);
            }
            _ => {
                let bound = occupied.clone();
                occupied.sort_unstable();
                occupied.dedup();
                stage.occupied = Some((bound, occupied.clone()));
            }
        }
        for output in outputs.iter_mut() {
            let plan = &output_plans[output.ordinal];
            let binding = &plan.binding;
            let block_index = usize::try_from(binding.block_index)
                .map_err(|error| error.to_string())?;
            let layout = &plan.layout;
            let already_bound =
                blocks.iter().all(|chip| chip[block_index].is_some());
            let (buffers, fresh_output) = if already_bound {
                (
                    blocks
                        .iter()
                        .map(|chip| chip[block_index].unwrap())
                        .collect::<Vec<_>>(),
                    false,
                )
            } else if output.identity != 0 && plan.reusable {
                let backing = self
                    .tensors
                    .get(&output.identity)
                    .into_iter()
                    .flatten()
                    .filter(|allocation| {
                        allocation
                            .layout
                            .covers_prefix(layout, output.bytes.len() as u64)
                    })
                    .flat_map(|allocation| &allocation.buffers)
                    .filter(|buffers| {
                        buffers.iter().enumerate().all(|(chip, buffer)| {
                            buffer.size >= layout.size
                                && occupied
                                    .binary_search(&(chip, buffer.address))
                                    .is_err()
                        })
                    })
                    .max_by_key(|buffers| buffers[0].size)
                    .cloned();
                let allocation = tensor_allocation(
                    &mut self.tensors,
                    &mut self.sessions,
                    &mut self.spare,
                    output.identity,
                    layout,
                )?;
                if let Some(backing) = backing
                    && !allocation.buffers.iter().any(|buffers| {
                        buffers
                            .iter()
                            .zip(&backing)
                            .all(|(left, right)| left.address == right.address)
                    })
                {
                    allocation.buffers.push(backing);
                }
                let available = allocation
                    .buffers
                    .iter()
                    .enumerate()
                    .filter(|(_, buffers)| {
                        buffers.iter().enumerate().all(|(chip, buffer)| {
                            occupied
                                .binary_search(&(chip, buffer.address))
                                .is_err()
                        })
                    })
                    .max_by_key(|(_, buffers)| buffers[0].size)
                    .map(|(index, _)| index);
                let fresh = available.is_none() || !allocation.initialized;
                let selected = match available {
                    Some(index) => index,
                    None => {
                        allocation.buffers.push(allocate_tensor(
                            &mut self.sessions,
                            &mut self.spare,
                            layout,
                        )?);
                        allocation.buffers.len() - 1
                    }
                };
                allocation.current = selected;
                touch(&self.kept, &mut self.kept_epoch, output.identity);
                (allocation.buffers[selected].clone(), fresh)
            } else {
                (fallback(stage, &mut self.sessions, block_index)?, false)
            };
            for chip in 0..chips {
                bind_block(&mut blocks[chip][block_index], buffers[chip])?;
                let whole = self
                    .whole_outputs
                    .contains(&(stage_ordinal, output.ordinal))
                    && layout.size == output.bytes.len() as u64;
                if fresh_output && !whole {
                    clear_chunks(
                        &mut clears[chip],
                        self.zero_buffers[chip].unwrap(),
                        buffers[chip].address,
                        layout.size,
                    );
                }
            }
        }
        for block_index in 0..stage.compiled.io_blocks.len() {
            if blocks.iter().any(|chip| chip[block_index].is_none()) {
                let buffers = fallback(stage, &mut self.sessions, block_index)?;
                for chip in 0..chips {
                    blocks[chip][block_index].get_or_insert(buffers[chip]);
                }
            }
        }
        let blocks = blocks
            .into_iter()
            .map(|chip| {
                chip.into_iter()
                    .map(|buffer| buffer.unwrap())
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        let mut argv = Vec::new();
        for chip in 0..chips {
            let mut words = vec![
                stage.constants[chip]
                    .map(|buffer| buffer.task_offset())
                    .unwrap_or(0),
                0,
            ];
            words.extend(stage.stacks[chip].iter().map(|buffer| {
                buffer.map(|buffer| buffer.task_offset()).unwrap_or(0)
            }));
            for binding in stage
                .compiled
                .task_inputs
                .iter()
                .chain(&stage.compiled.task_outputs)
            {
                words.push(binding_address(&blocks[chip], binding)?);
            }
            argv.push(words);
        }
        let tasks = &stage.tasks;
        let downloads = if let Some((targets, ranges)) = completion.as_mut() {
            collect_downloads(
                &self.sessions,
                stage,
                &blocks,
                outputs,
                targets,
                ranges,
            )?
        } else {
            vec![Vec::new(); chips]
        };
        if chips > 1 {
            // Peer-visible padding joins the common input completion boundary.
            for (clears, task_clears) in clears.iter_mut().zip(&mut task_clears)
            {
                clears.append(task_clears);
            }
        }
        let prepared_at = started.map(|_| Instant::now());
        if let (
            Some(timing),
            Some(started),
            Some(inputs_at),
            Some(prepared_at),
        ) = (&mut self.timing, started, inputs_at, prepared_at)
        {
            timing.input_loop += inputs_at - started;
            timing.output_loop += prepared_at - inputs_at;
        }
        let barrier = Barrier::new(chips);
        let input_failed = AtomicBool::new(false);
        let sessions =
            self.sessions.iter_mut().map(Mutex::new).collect::<Vec<_>>();
        let run_chip = |chip: usize| -> Result<
            Option<(Duration, Duration, Duration)>,
            String,
        > {
            let mut session = sessions[chip].lock().unwrap();
            let begin = prepared_at.map(|_| Instant::now());
            // The spilled arguments of the chip's tasks join its input
            // transfers.
            let mut argv_words = Vec::new();
            let argv_uploads = tasks
                .iter()
                .filter(|task| task.chip == chip)
                .map(|task| {
                    let mut words = Vec::new();
                    let transfer = session.argv_transfer(
                        task.group,
                        task.task_id,
                        &argv[chip],
                        &mut words,
                    );
                    argv_words.push(words);
                    transfer
                })
                .collect::<std::io::Result<Vec<_>>>()
                .map_err(|error| error.to_string());
            let input_result = argv_uploads.and_then(|argv_uploads| {
                session
                    .copy_hbm_many(&clears[chip])
                    .map_err(|error| error.to_string())?;
                let joined = uploads[chip]
                    .iter()
                    .copied()
                    .chain(argv_uploads.into_iter().flatten())
                    .collect::<Vec<_>>();
                submit_transfers(
                    &mut session,
                    DmaDirection::HostToDevice,
                    &joined,
                )?;
                for task in tasks.iter().filter(|task| task.chip == chip) {
                    session.hold_argv(task.group, task.task_id, &argv[chip]);
                }
                Ok(())
            });
            drop(argv_words);
            if input_result.is_err() {
                input_failed.store(true, Ordering::Release);
            }
            barrier.wait();
            input_result?;
            if input_failed.load(Ordering::Acquire) {
                return Err("resident chip input transfer failed".into());
            }
            let uploaded_at = begin.map(|_| Instant::now());
            let commands = tasks
                .iter()
                .filter(|task| task.chip == chip)
                .map(|task| (task.group, task.task_id, argv[chip].as_slice()))
                .collect::<Vec<_>>();
            // On one chip, one task joins the session's queued runs with its
            // padding copies; its outputs reach the host through a later
            // transfer, which completes the queue first.
            let task_result = match (commands.as_slice(), chips == 1) {
                ([(group, task, argv)], true) => {
                    session.queue_task(*group, *task, argv, &task_clears[chip])
                }
                _ => {
                    session.run_tasks_with_copies(&commands, &task_clears[chip])
                }
            }
            .map_err(|error| error.to_string());
            if task_result.is_err() {
                input_failed.store(true, Ordering::Release);
            }
            barrier.wait();
            task_result?;
            if input_failed.load(Ordering::Acquire) {
                return Err("resident chip execution failed".into());
            }
            let executed_at = begin.map(|_| Instant::now());
            submit_transfers(
                &mut session,
                DmaDirection::DeviceToHost,
                &downloads[chip],
            )?;
            Ok(begin.map(|begin| {
                (
                    uploaded_at.unwrap() - begin,
                    executed_at.unwrap() - uploaded_at.unwrap(),
                    executed_at.unwrap().elapsed(),
                )
            }))
        };
        // One chip runs its schedule on the calling thread; chips beyond one
        // run on the pool, one worker per chip.
        let durations = if chips == 1 {
            vec![run_chip(0)]
        } else {
            self.workers.broadcast(|context| run_chip(context.index()))
        };
        drop(sessions);
        let mut elapsed = (Duration::ZERO, Duration::ZERO, Duration::ZERO);
        for duration in durations {
            if let Some(duration) = duration? {
                elapsed.0 = elapsed.0.max(duration.0);
                elapsed.1 = elapsed.1.max(duration.1);
                elapsed.2 = elapsed.2.max(duration.2);
            }
        }
        for input in inputs.iter().filter(|input| {
            matches!(
                input.residency,
                InputResidency::Mutable | InputResidency::DeviceResidentMutable
            ) && input.identity != 0
        }) {
            let layout = &input_plans[input.ordinal].layout;
            touch(&self.kept, &mut self.kept_epoch, input.identity);
            let generation =
                self.generations.entry(input.identity).or_default();
            *generation = generation
                .checked_add(1)
                .ok_or("resident tensor generation")?;
            if let Some(allocation) =
                self.tensors.get_mut(&input.identity).and_then(|layouts| {
                    layouts
                        .iter_mut()
                        .find(|allocation| allocation.layout.accepts(layout))
                })
            {
                allocation.generation = *generation;
            }
        }
        stage.active_blocks = blocks;
        stage.unchanged_inputs = unchanged;
        stage.active_inputs.resize(inputs.len(), 0);
        for input in inputs {
            stage.active_inputs[input.ordinal] = input.identity;
        }
        self.record_device_outputs(stage_ordinal, outputs)?;
        if let (Some(timing), Some(started)) = (&mut self.timing, started) {
            timing.calls += 1;
            timing.inputs += prepared_at.unwrap() - started + elapsed.0;
            timing.input_transfer += elapsed.0;
            timing.cleared_bytes += clears
                .iter()
                .chain(&task_clears)
                .flatten()
                .map(|transfer| transfer.2)
                .sum::<u64>();
            timing.uploaded_bytes += uploads
                .iter()
                .flatten()
                .map(|transfer| transfer.len)
                .sum::<u64>();
            timing.written_inputs +=
                written.iter().filter(|&&written| written).count() as u64;
            timing.tasks += elapsed.1;
            timing.outputs += elapsed.2;
            timing.total += started.elapsed();
        }
        if let Some((targets, ranges)) = completion {
            self.record_host_contents(stage_ordinal, outputs, targets, ranges)?;
        }
        let mut profiled = false;
        if let Some(timing) = &mut self.timing {
            if timing.calls % 392 == 0 {
                timing.report();
            }
            if timing.calls % 16 == 0 {
                timing.report_window();
            }
            profiled = timing.calls % PROFILE_CALLS == 0;
        }
        if profiled {
            self.report_profile();
        }
        Ok(())
    }

    pub(crate) fn download_results(
        &mut self,
        stage_ordinal: usize,
        outputs: &mut [OutputPort<'_>],
        targets: &mut [(usize, &mut [u8])],
    ) -> Result<(), String> {
        self.download_result_spans(
            stage_ordinal,
            outputs,
            targets,
            &BTreeMap::new(),
        )
    }

    pub(crate) fn download_result_spans(
        &mut self,
        stage_ordinal: usize,
        outputs: &mut [OutputPort<'_>],
        targets: &mut [(usize, &mut [u8])],
        ranges: &BTreeMap<usize, Vec<(u64, u64)>>,
    ) -> Result<(), String> {
        let started = self.timing.as_ref().map(|_| Instant::now());
        let stage = self
            .stages
            .get(stage_ordinal)
            .ok_or("resident result stage ordinal")?;
        let output_plans = Arc::clone(&stage.output_plans);
        let blocks = &stage.active_blocks;
        let parallel = outputs
            .iter()
            .all(|output| output_plans[output.ordinal].disjoint_downloads)
            && targets.iter().all(|(ordinal, _)| {
                stage.input_plans[*ordinal].disjoint_downloads
            });
        let downloads = collect_downloads(
            &self.sessions,
            stage,
            blocks,
            outputs,
            targets,
            ranges,
        )?;
        if parallel {
            sessions_parallel(
                &self.workers,
                &mut self.sessions,
                |chip, session| {
                    submit_transfers(
                        session,
                        DmaDirection::DeviceToHost,
                        &downloads[chip],
                    )
                },
            )?;
        } else {
            for (session, transfers) in self.sessions.iter_mut().zip(&downloads)
            {
                submit_transfers(
                    session,
                    DmaDirection::DeviceToHost,
                    transfers,
                )?;
            }
        }
        self.record_host_contents(stage_ordinal, outputs, targets, ranges)?;
        if let (Some(timing), Some(started)) = (&mut self.timing, started) {
            let elapsed = started.elapsed();
            timing.outputs += elapsed;
            timing.total += elapsed;
            if timing.calls % 512 == 0 {
                timing.report();
            }
        }
        Ok(())
    }

    pub(crate) fn download_output_range(
        &mut self,
        stage_ordinal: usize,
        output: &mut OutputPort<'_>,
        offset: u64,
        length: u64,
    ) -> Result<(), String> {
        let start =
            usize::try_from(offset).map_err(|error| error.to_string())?;
        let count =
            usize::try_from(length).map_err(|error| error.to_string())?;
        let end = start
            .checked_add(count)
            .ok_or("resident output range extent")?;
        if end > output.bytes.len() {
            return Err("resident output range exceeds public bytes".into());
        }
        if count == 0 {
            return Ok(());
        }
        let started = self.timing.as_ref().map(|_| Instant::now());
        let stage = self
            .stages
            .get(stage_ordinal)
            .ok_or("resident result stage ordinal")?;
        let plan = stage
            .output_plans
            .get(output.ordinal)
            .ok_or("resident output ordinal")?;
        let binding = &plan.binding;
        // The output's own tensor allocation holds its bytes after later calls
        // of this stage bind other tensors to the same block.
        let generation =
            self.generations.get(&output.identity).copied().unwrap_or(0);
        let held = self
            .tensors
            .get(&output.identity)
            .into_iter()
            .flatten()
            .find(|allocation| {
                output.identity != 0
                    && allocation.initialized
                    && allocation.generation == generation
                    && allocation.layout.accepts(&plan.layout)
            })
            .map(|allocation| allocation.buffers[allocation.current].clone());
        output.bytes[start..end].fill(0);
        let mut downloads = Vec::with_capacity(self.sessions.len());
        for (chip, session) in self.sessions.iter().enumerate() {
            let buffer =
                held.as_ref().and_then(|buffers| buffers.get(chip)).ok_or(
                    "resident output range requires its device allocation",
                )?;
            let selected = clip_host_spans(
                &plan.downloads[chip],
                &[(offset, length)],
                plan.ordered_downloads[chip],
            )?;
            let mut transfers = Vec::new();
            host_transfers(
                session,
                *buffer,
                binding.offset,
                &selected,
                &[],
                Some(&mut *output.bytes),
                true,
                &mut transfers,
            )?;
            downloads.push(transfers);
        }
        if plan.disjoint_downloads {
            sessions_parallel(
                &self.workers,
                &mut self.sessions,
                |chip, session| {
                    submit_transfers(
                        session,
                        DmaDirection::DeviceToHost,
                        &downloads[chip],
                    )
                },
            )?;
        } else {
            for (session, transfers) in self.sessions.iter_mut().zip(&downloads)
            {
                submit_transfers(
                    session,
                    DmaDirection::DeviceToHost,
                    transfers,
                )?;
            }
        }
        self.host_contents.remove(&output.identity);
        if let (Some(timing), Some(started)) = (&mut self.timing, started) {
            let elapsed = started.elapsed();
            timing.outputs += elapsed;
            timing.total += elapsed;
        }
        Ok(())
    }

    fn record_device_outputs(
        &mut self,
        stage_ordinal: usize,
        outputs: &[OutputPort<'_>],
    ) -> Result<(), String> {
        let stage = self
            .stages
            .get(stage_ordinal)
            .ok_or("resident result stage ordinal")?;
        let output_plans = &stage.output_plans;
        let blocks = &stage.active_blocks;
        for output in outputs.iter() {
            if output.identity == 0 {
                continue;
            }
            touch(&self.kept, &mut self.kept_epoch, output.identity);
            let generation =
                self.generations.entry(output.identity).or_default();
            *generation = generation
                .checked_add(1)
                .ok_or("resident tensor generation")?;
            // The device now holds bytes the host copy of an earlier input of
            // this identity lacks: a later input of it compares afresh.
            self.host_contents.remove(&output.identity);
            let plan = &output_plans[output.ordinal];
            let binding = &plan.binding;
            let layout = &plan.layout;
            if let Some(allocation) =
                self.tensors.get_mut(&output.identity).and_then(|layouts| {
                    layouts
                        .iter_mut()
                        .find(|allocation| allocation.layout.accepts(layout))
                })
            {
                let buffers = &allocation.buffers[allocation.current];
                if buffers.iter().enumerate().all(|(chip, buffer)| {
                    buffer.address
                        == blocks[chip][binding.block_index as usize].address
                }) {
                    allocation.initialized = true;
                    allocation.generation = *generation;
                    allocation.output_padding = true;
                    allocation.zero_tail_after = None;
                }
            }
        }
        Ok(())
    }

    fn record_host_contents(
        &mut self,
        stage_ordinal: usize,
        outputs: &[OutputPort<'_>],
        targets: &[(usize, &mut [u8])],
        ranges: &BTreeMap<usize, Vec<(u64, u64)>>,
    ) -> Result<(), String> {
        let stage = self
            .stages
            .get(stage_ordinal)
            .ok_or("resident result stage ordinal")?;
        for output in outputs.iter() {
            if output.identity == 0
                || !self.compared_inputs.contains(&output.identity)
            {
                continue;
            }
            let contents =
                self.host_contents.entry(output.identity).or_default();
            contents.clear();
            contents.extend_from_slice(output.bytes);
        }
        for (ordinal, target) in targets.iter() {
            let identity =
                stage.active_inputs.get(*ordinal).copied().unwrap_or(0);
            if identity != 0 {
                let contents = self.host_contents.entry(identity).or_default();
                // The call brought back its ranges alone: a host record of
                // the same length takes those bytes, the rest stands.
                match ranges.get(ordinal) {
                    Some(ranges) if contents.len() == target.len() => {
                        for &(start, length) in ranges {
                            let start = usize::try_from(start)
                                .unwrap_or(usize::MAX)
                                .min(target.len());
                            let end = start
                                .saturating_add(
                                    usize::try_from(length)
                                        .unwrap_or(usize::MAX),
                                )
                                .min(target.len());
                            contents[start..end]
                                .copy_from_slice(&target[start..end]);
                        }
                    }
                    _ => {
                        contents.clear();
                        contents.extend_from_slice(target);
                    }
                }
            }
        }
        Ok(())
    }
}

fn collect_downloads(
    sessions: &[RngdSession],
    stage: &ResidentStage,
    blocks: &[Vec<DeviceBuffer>],
    outputs: &mut [OutputPort<'_>],
    targets: &mut [(usize, &mut [u8])],
    ranges: &BTreeMap<usize, Vec<(u64, u64)>>,
) -> Result<Vec<Vec<DmaTransfer>>, String> {
    let output_plans = &stage.output_plans;
    let mut downloads = Vec::with_capacity(sessions.len());
    for (chip, session) in sessions.iter().enumerate() {
        let mut transfers = Vec::new();
        for output in outputs.iter_mut() {
            let plan = &output_plans[output.ordinal];
            let binding = &plan.binding;
            let index = usize::try_from(binding.block_index)
                .map_err(|error| error.to_string())?;
            let buffer = blocks
                .get(chip)
                .and_then(|blocks| blocks.get(index))
                .ok_or("resident result download follows execution")?;
            host_transfers(
                session,
                *buffer,
                binding.offset,
                &plan.downloads[chip],
                &[],
                Some(&mut *output.bytes),
                true,
                &mut transfers,
            )?;
        }
        for (port_ordinal, target) in targets.iter_mut() {
            let port = stage
                .compiled
                .inputs
                .get(*port_ordinal)
                .ok_or("resident mutable input ordinal")?;
            if !port.mutable {
                return Err(
                    "resident mutable download requires a mutable public port"
                        .into(),
                );
            }
            let plan = &stage.input_plans[*port_ordinal];
            let binding = &plan.binding;
            let index = usize::try_from(binding.block_index)
                .map_err(|error| error.to_string())?;
            let buffer = blocks
                .get(chip)
                .and_then(|blocks| blocks.get(index))
                .ok_or("resident mutable download follows execution")?;
            let selected;
            let spans = if let Some(ranges) = ranges.get(port_ordinal) {
                selected = clip_host_spans(
                    &plan.downloads[chip],
                    ranges,
                    plan.ordered_downloads[chip],
                )?;
                selected.as_slice()
            } else {
                &plan.downloads[chip]
            };
            host_transfers(
                session,
                *buffer,
                binding.offset,
                spans,
                &[],
                Some(&mut **target),
                true,
                &mut transfers,
            )?;
        }
        downloads.push(transfers);
    }
    Ok(downloads)
}

fn sessions_parallel(
    pool: &rayon::ThreadPool,
    sessions: &mut [RngdSession],
    operation: impl Fn(usize, &mut RngdSession) -> Result<(), String> + Sync,
) -> Result<(), String> {
    if sessions.len() == 1 {
        return operation(0, &mut sessions[0]);
    }
    let results = pool.install(|| {
        sessions
            .par_iter_mut()
            .enumerate()
            .map(|(chip, session)| operation(chip, session))
            .collect::<Vec<_>>()
    });
    for result in results {
        result?;
    }
    Ok(())
}

fn clear_chunks(
    transfers: &mut Vec<(u64, u64, u64)>,
    zero: DeviceBuffer,
    mut destination: u64,
    mut length: u64,
) {
    while length != 0 {
        let count = length.min(zero.size);
        transfers.push((zero.address, destination, count));
        destination += count;
        length -= count;
    }
}

fn device_padding(layout: &TensorLayout, chip: usize) -> Result<bool, String> {
    let mut spans = Vec::new();
    for fragment in &layout.fragments[chip] {
        spans.extend(regions(&fragment.destination)?);
    }
    spans.sort_unstable();
    let mut end = 0;
    for (start, length) in spans {
        if start > end {
            return Ok(true);
        }
        end =
            end.max(start.checked_add(length).ok_or("resident padded extent")?);
    }
    Ok(end < layout.size)
}

fn resident_port(
    compiled: &DeviceStage,
    port: &PublicPort,
    input: bool,
    known: &mut Vec<TensorLayout>,
) -> Result<ResidentPort, String> {
    let binding = port_binding(compiled, port)?.clone();
    let block = usize::try_from(binding.block_index)
        .map_err(|error| error.to_string())?;
    let layout = tensor_layout(compiled, port, input)?;
    let layout = match known.iter().find(|other| **other == layout) {
        Some(other) => other.clone(),
        None => {
            known.push(layout.clone());
            layout
        }
    };
    let reusable = standalone(compiled, port, block)?;
    let padding = if input {
        (0..compiled.chip_count)
            .map(|chip| device_padding(&layout, chip))
            .collect::<Result<Vec<_>, _>>()?
    } else {
        Vec::new()
    };
    let transfers = Arc::clone(&layout.spans);
    let downloads = if !input || port.mutable {
        Arc::new(download_owners(&transfers)?)
    } else {
        Arc::clone(&transfers)
    };
    let disjoint_downloads = if !input || port.mutable {
        disjoint_host_spans(&downloads)?
    } else {
        false
    };
    let ordered_downloads = downloads
        .iter()
        .map(|spans| {
            spans.windows(2).all(|pair| {
                pair[0]
                    .0
                    .checked_add(pair[0].2)
                    .is_some_and(|end| end <= pair[1].0)
            })
        })
        .collect();
    let mut spans = downloads
        .iter()
        .flatten()
        .map(|&(host, _, length)| (host, host.saturating_add(length)))
        .collect::<Vec<_>>();
    spans.sort_unstable();
    let mut covered = 0;
    for (start, end) in spans {
        if start > covered {
            break;
        }
        covered = covered.max(end);
    }
    Ok(ResidentPort {
        binding,
        layout,
        reusable,
        padding,
        transfers,
        downloads,
        ordered_downloads,
        disjoint_downloads,
        covered,
    })
}

fn download_owners(transfers: &[Spans]) -> Result<Vec<Spans>, String> {
    let mut result = vec![Vec::new(); transfers.len()];
    let mut covered: Vec<(u64, u64)> = Vec::new();
    // Preserve the final writer of each host byte in ascending chip order.
    for chip in (0..transfers.len()).rev() {
        for &(host, device, length) in &transfers[chip] {
            let end = host
                .checked_add(length)
                .ok_or("resident download span end")?;
            let mut cursor = host;
            for &(begin, stop) in &covered {
                if stop <= cursor {
                    continue;
                }
                if begin >= end {
                    break;
                }
                if begin > cursor {
                    result[chip].push((
                        cursor,
                        device + cursor - host,
                        begin - cursor,
                    ));
                }
                cursor = cursor.max(stop).min(end);
            }
            if cursor < end {
                result[chip].push((
                    cursor,
                    device + cursor - host,
                    end - cursor,
                ));
            }
        }
        for &(host, _, length) in &transfers[chip] {
            covered.push((
                host,
                host.checked_add(length)
                    .ok_or("resident download span end")?,
            ));
        }
        covered.sort_unstable();
        let mut joined: Vec<(u64, u64)> = Vec::new();
        for (begin, end) in covered.drain(..) {
            if let Some(last) = joined.last_mut().filter(|last| begin <= last.1)
            {
                last.1 = last.1.max(end);
            } else {
                joined.push((begin, end));
            }
        }
        covered = joined;
    }
    Ok(result)
}

fn disjoint_host_spans(
    transfers: &[Vec<(u64, u64, u64)>],
) -> Result<bool, String> {
    if transfers.len() <= 1 {
        return Ok(true);
    }
    let mut spans = Vec::new();
    for (chip, transfers) in transfers.iter().enumerate() {
        for &(host, _, size) in transfers {
            if size != 0 {
                spans.push((
                    host,
                    host.checked_add(size).ok_or("resident host span end")?,
                    chip,
                ));
            }
        }
    }
    spans.sort_unstable();
    let mut ends = vec![0; transfers.len()];
    for (start, end, chip) in spans {
        if ends
            .iter()
            .enumerate()
            .any(|(other, &end)| other != chip && end > start)
        {
            return Ok(false);
        }
        ends[chip] = ends[chip].max(end);
    }
    Ok(true)
}

fn allocate_block(
    session: &mut RngdSession,
    size: u64,
    kind: &str,
) -> Result<Option<DeviceBuffer>, String> {
    if size == 0 {
        Ok(None)
    } else {
        let result = if kind == "NpuDramShared" {
            session.allocate_shared(size, 256)
        } else {
            session.allocate(size, 256)
        };
        result
            .map(Some)
            .map_err(|error| format!("{kind} block of {size} bytes: {error}"))
    }
}

/// Device buffers for `layout`: the earliest retired spare set of the same
/// kind and size, else the earliest one of the same kind wide enough, else
/// new ones from the arena. The spare sets keep their retire order: a
/// request's tensors the guest allocates in the order it freed the last
/// request's (its KV cache) take the buffers their predecessors held, and
/// the stage texts' invocation words for them hold.
fn allocate_tensor(
    sessions: &mut [RngdSession],
    spare: &mut Vec<(bool, Vec<DeviceBuffer>)>,
    layout: &TensorLayout,
) -> Result<Vec<DeviceBuffer>, String> {
    let (chips, size) = (sessions.len(), layout.size.max(1));
    let fits = |(shared, buffers): &(bool, Vec<DeviceBuffer>), exact: bool| {
        *shared == layout.shared
            && buffers.len() == chips
            && buffers.iter().all(|buffer| {
                if exact {
                    buffer.size == size
                } else {
                    buffer.size >= size
                }
            })
    };
    if let Some(at) = spare
        .iter()
        .position(|held| fits(held, true))
        .or_else(|| spare.iter().position(|held| fits(held, false)))
    {
        return Ok(spare.remove(at).1);
    }
    sessions
        .iter_mut()
        .map(|session| {
            let result = if layout.shared {
                session.allocate_shared(layout.size.max(1), 256)
            } else {
                session.allocate(layout.size.max(1), 256)
            };
            result.map_err(|error| error.to_string())
        })
        .collect()
}

fn tensor_allocation<'a>(
    tensors: &'a mut BTreeMap<u64, Vec<TensorAllocation>>,
    sessions: &mut [RngdSession],
    spare: &mut Vec<(bool, Vec<DeviceBuffer>)>,
    identity: u64,
    layout: &TensorLayout,
) -> Result<&'a mut TensorAllocation, String> {
    let layouts = tensors.entry(identity).or_default();
    let index = match layouts
        .iter()
        .position(|allocation| allocation.layout.accepts(layout))
    {
        Some(index) => index,
        None => {
            layouts.push(TensorAllocation {
                layout: layout.clone(),
                buffers: vec![allocate_tensor(sessions, spare, layout)?],
                current: 0,
                initialized: false,
                generation: 0,
                output_padding: false,
                zero_tail_after: None,
            });
            layouts.len() - 1
        }
    };
    Ok(&mut layouts[index])
}

fn fallback(
    stage: &mut ResidentStage,
    sessions: &mut [RngdSession],
    index: usize,
) -> Result<Vec<DeviceBuffer>, String> {
    let block = &stage.compiled.io_blocks[index];
    let mut result = Vec::new();
    for (chip, session) in sessions.iter_mut().enumerate() {
        if stage.fallback_blocks[chip][index].is_none() {
            let buffer =
                allocate_block(session, block.size.max(1), &block.kind)?
                    .unwrap();
            if let Some(bytes) = &block.initial {
                let offset = if bytes.length == block.size {
                    0
                } else {
                    chip as u64 * block.size
                };
                let source = bytes.slice(offset, block.size)?;
                session
                    .upload_file(
                        buffer.address,
                        &source.path,
                        source.offset,
                        source.length,
                    )
                    .map_err(|error| error.to_string())?;
            }
            stage.fallback_blocks[chip][index] = Some(buffer);
        }
        result.push(stage.fallback_blocks[chip][index].unwrap());
    }
    Ok(result)
}

fn require_ports(
    ordinals: impl Iterator<Item = usize>,
    count: usize,
) -> Result<(), String> {
    let supplied = ordinals.collect::<BTreeSet<_>>();
    if supplied.len() != count || supplied.iter().copied().ne(0..count) {
        return Err(format!(
            "resident invocation requires public ordinals 0..{count}"
        ));
    }
    Ok(())
}

fn port_binding<'a>(
    compiled: &'a DeviceStage,
    port: &PublicPort,
) -> Result<&'a TaskTensorBinding, String> {
    compiled
        .task_inputs
        .iter()
        .chain(&compiled.task_outputs)
        .find(|binding| binding.tensor_index == port.device_tensor)
        .ok_or_else(|| {
            format!(
                "stage private binding for public tensor {}",
                port.public_tensor
            )
        })
}

fn standalone(
    compiled: &DeviceStage,
    port: &PublicPort,
    index: usize,
) -> Result<bool, String> {
    let binding = port_binding(compiled, port)?;
    if binding.offset != 0 {
        return Ok(false);
    }
    for other in compiled.inputs.iter().chain(&compiled.outputs) {
        let other_binding = port_binding(compiled, other)?;
        if other_binding.block_index == index as u64
            && other_binding.tensor_index != binding.tensor_index
        {
            let alias = compiled.mutable_aliases.get(&binding.tensor_index)
                == Some(&other_binding.tensor_index)
                || compiled.mutable_aliases.get(&other_binding.tensor_index)
                    == Some(&binding.tensor_index);
            if !alias || other_binding.offset != binding.offset {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn tensor_layout(
    compiled: &DeviceStage,
    port: &PublicPort,
    input: bool,
) -> Result<TensorLayout, String> {
    let binding = port_binding(compiled, port)?;
    let block = compiled
        .io_blocks
        .get(
            usize::try_from(binding.block_index)
                .map_err(|error| error.to_string())?,
        )
        .ok_or("stage public I/O block index")?;
    let fragments = if let Some(index) = port.copy {
        let copy = &compiled.copies[index];
        if copy.fragments_by_chip.len() != compiled.chip_count {
            return Err("stage Copy chip extent".into());
        }
        copy.fragments_by_chip
            .iter()
            .map(|chip| {
                chip.iter()
                    .map(|fragment| {
                        if input {
                            fragment.clone()
                        } else {
                            CopyFragment {
                                source: fragment.destination.clone(),
                                destination: fragment.source.clone(),
                            }
                        }
                    })
                    .collect()
            })
            .collect()
    } else {
        let slice = CopySlice {
            base: 0,
            axes: vec![crate::layout::StridedAxis {
                tag: crate::layout::AxisTag::None,
                size: binding.size_in_bytes,
                stride: 1,
            }],
        };
        vec![
            vec![CopyFragment {
                source: slice.clone(),
                destination: slice
            }];
            compiled.chip_count
        ]
    };
    let spans = Arc::new(
        fragments
            .iter()
            .map(|fragments: &Vec<CopyFragment>| {
                let mut spans = Vec::new();
                for fragment in fragments {
                    spans.extend(pairs(fragment)?);
                }
                Ok(spans)
            })
            .collect::<Result<Vec<_>, String>>()?,
    );
    Ok(TensorLayout {
        size: block.size,
        shared: block.kind == "NpuDramShared",
        fragments,
        spans,
    })
}

fn bind_block(
    slot: &mut Option<DeviceBuffer>,
    buffer: DeviceBuffer,
) -> Result<(), String> {
    if slot.is_some_and(|bound| bound.address != buffer.address) {
        return Err(
            "stage shared I/O block requires one resident allocation".into()
        );
    }
    *slot = Some(buffer);
    Ok(())
}

fn binding_address(
    blocks: &[DeviceBuffer],
    binding: &TaskTensorBinding,
) -> Result<u64, String> {
    let buffer = blocks
        .get(
            usize::try_from(binding.block_index)
                .map_err(|error| error.to_string())?,
        )
        .ok_or("stage private I/O block index")?;
    if binding
        .offset
        .checked_add(binding.size_in_bytes)
        .is_none_or(|end| end > buffer.size)
    {
        return Err("stage private argument extent".into());
    }
    buffer
        .task_offset()
        .checked_add(binding.offset)
        .ok_or_else(|| "stage private argument address".into())
}

fn regions(slice: &CopySlice) -> Result<Vec<(u64, u64)>, String> {
    if slice.axes.iter().any(|axis| axis.size == 0) {
        return Ok(Vec::new());
    }
    let mut length = 1u64;
    let mut outer = slice.axes.len();
    while outer > 0 && slice.axes[outer - 1].stride == length {
        length = length
            .checked_mul(slice.axes[outer - 1].size)
            .ok_or("stage Copy region extent")?;
        outer -= 1;
    }
    let axes = &slice.axes[..outer];
    let count = axes
        .iter()
        .try_fold(1u64, |count, axis| count.checked_mul(axis.size))
        .ok_or("stage Copy region count")?;
    let mut result = Vec::with_capacity(
        usize::try_from(count).map_err(|error| error.to_string())?,
    );
    for linear in 0..count {
        let mut index = linear;
        let mut address = slice.base;
        for axis in axes.iter().rev() {
            address = address
                .checked_add(
                    (index % axis.size)
                        .checked_mul(axis.stride)
                        .ok_or("stage Copy axis address")?,
                )
                .ok_or("stage Copy address")?;
            index /= axis.size;
        }
        result.push((address, length));
    }
    Ok(result)
}

fn pairs(fragment: &CopyFragment) -> Result<Vec<(u64, u64, u64)>, String> {
    let host = regions(&fragment.source)?;
    let device = regions(&fragment.destination)?;
    let mut result: Vec<(u64, u64, u64)> = Vec::new();
    let (mut h, mut d, mut ho, mut doff) = (0, 0, 0, 0);
    while h < host.len() && d < device.len() {
        let length = (host[h].1 - ho).min(device[d].1 - doff);
        let source =
            host[h].0.checked_add(ho).ok_or("stage Copy host address")?;
        let destination = device[d]
            .0
            .checked_add(doff)
            .ok_or("stage Copy device address")?;
        if let Some(previous) = result.last_mut().filter(|previous| {
            previous.0 + previous.2 == source
                && previous.1 + previous.2 == destination
        }) {
            previous.2 = previous
                .2
                .checked_add(length)
                .ok_or("stage Copy joined extent")?;
        } else {
            result.push((source, destination, length));
        }
        ho += length;
        doff += length;
        if ho == host[h].1 {
            h += 1;
            ho = 0;
        }
        if doff == device[d].1 {
            d += 1;
            doff = 0;
        }
    }
    if h != host.len() || d != device.len() {
        return Err("stage Copy requires equal logical byte volumes".into());
    }
    Ok(result)
}

/// The transfers that move `spans` between the device buffer at `offset`
/// and the host bytes (`source`, or `target` where a download writes).
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is one independent input of the transfer list"
)]
fn host_transfers(
    session: &RngdSession,
    buffer: DeviceBuffer,
    offset: u64,
    spans: &[(u64, u64, u64)],
    source: &[u8],
    mut target: Option<&mut [u8]>,
    mutable_prefix: bool,
    transfers: &mut Vec<DmaTransfer>,
) -> Result<(), String> {
    let host_length = target
        .as_ref()
        .map(|target| target.len())
        .unwrap_or(source.len()) as u64;
    let host_address = target
        .as_mut()
        .map(|target| target.as_mut_ptr() as u64)
        .unwrap_or(source.as_ptr() as u64);
    for &(host, device, mut length) in spans {
        if mutable_prefix {
            if host >= host_length {
                continue;
            }
            length = length.min(host_length - host);
        }
        if host.checked_add(length).is_none_or(|end| end > host_length)
            || offset
                .checked_add(device)
                .and_then(|value| value.checked_add(length))
                .is_none_or(|end| end > buffer.size)
        {
            return Err(
                "stage Copy requires complete public and device byte spans"
                    .into(),
            );
        }
        let mut position = 0;
        while length != 0 {
            let count = length.min(1 << 30);
            let host = host_address
                .checked_add(host)
                .and_then(|value| value.checked_add(position))
                .ok_or("resident host address")?;
            let address = buffer
                .address
                .checked_add(offset)
                .and_then(|value| value.checked_add(device))
                .and_then(|value| value.checked_add(position))
                .ok_or("resident device address")?;
            let device = session
                .dma_address(address, count)
                .map_err(|error| error.to_string())?;
            let (src, dst) = if target.is_some() {
                (device, host)
            } else {
                (host, device)
            };
            transfers.push(DmaTransfer {
                src,
                dst,
                len: count,
            });
            length -= count;
            position += count;
        }
    }
    Ok(())
}

fn clip_host_spans(
    spans: &[(u64, u64, u64)],
    ranges: &[(u64, u64)],
    ordered: bool,
) -> Result<Vec<(u64, u64, u64)>, String> {
    let mut selected = Vec::new();
    if ordered {
        for &(begin, length) in ranges {
            let end = begin
                .checked_add(length)
                .ok_or("resident changed span extent")?;
            let first = spans
                .partition_point(|&(host, _, length)| host + length <= begin);
            for &(host, device, length) in
                spans[first..].iter().take_while(|span| span.0 < end)
            {
                let stop = host
                    .checked_add(length)
                    .ok_or("resident host span extent")?
                    .min(end);
                let start = begin.max(host);
                if start < stop {
                    selected.push((
                        start,
                        device
                            .checked_add(start - host)
                            .ok_or("resident device span extent")?,
                        stop - start,
                    ));
                }
            }
        }
        return Ok(selected);
    }
    for &(host, device, length) in spans {
        let end = host
            .checked_add(length)
            .ok_or("resident host span extent")?;
        for &(begin, length) in ranges {
            let stop = begin
                .checked_add(length)
                .ok_or("resident changed span extent")?
                .min(end);
            let start = begin.max(host);
            if start < stop {
                selected.push((
                    start,
                    device
                        .checked_add(start - host)
                        .ok_or("resident device span extent")?,
                    stop - start,
                ));
            }
        }
    }
    Ok(selected)
}

fn submit_transfers(
    session: &mut RngdSession,
    direction: DmaDirection,
    transfers: &[DmaTransfer],
) -> Result<(), String> {
    let mut start = 0;
    while start < transfers.len() {
        // The direct channel batches up to 64 spans and 4 MiB per PLDA chain.
        let direct = session.config().direct_scatter;
        let limit = if direct { 4 << 20 } else { 1 << 30 };
        let count = if direct { 64 } else { usize::MAX };
        let mut end = start + 1;
        let mut bytes = transfers[start].len;
        while end < transfers.len()
            && end - start < count
            && bytes + transfers[end].len <= limit
        {
            bytes += transfers[end].len;
            end += 1;
        }
        // Input and output slices remain borrowed until all submitted CQEs.
        unsafe { session.scatter(0, direction, &transfers[start..end]) }
            .map_err(|error| error.to_string())?;
        start = end;
    }
    Ok(())
}

/// The outputs a call completes into, and the ranges each one keeps.
type Completion<'a, 'b, 'c> = (
    &'a mut [(usize, &'b mut [u8])],
    &'c BTreeMap<usize, Vec<(u64, u64)>>,
);

/// Download spans `(host offset, device offset, bytes)` of one chip.
type Spans = Vec<(u64, u64, u64)>;
