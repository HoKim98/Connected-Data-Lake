use alloc::{collections::BTreeMap, rc::Rc, string::String, vec::Vec};
use core::cell::{Cell, RefCell};

use serde::Serialize;
use wasm_direct_core::primitive::{Primitive, U64Primitive};

#[cfg(all(feature = "subring-rdma", target_os = "linux"))]
pub(crate) use crate::consts::subring_device::{
    ATOMICS_COMPLETED, COMPLETED, NATIVE_PEAK, WIDE_COMPLETED,
};
pub(crate) use crate::consts::subring_device::{
    DEVICE, FILE_ALIGN, FILE_DEVICE, FILE_READ, INDEX, KIND, LEASED_COMPARE,
    LENGTH, OFFSET, POOL_STATS, PUBLISH, RING, WIDE_COMPARE,
};
use crate::{
    SqlError, SqlResult,
    subring::{Arena, DeviceBuffer, Entry, SubRing},
    subring_carrier::{Carrier, Pool, Remote},
};

fn allocation(error: impl core::fmt::Display) -> SqlError {
    SqlError::new("53200", alloc::format!("{error}"))
}

struct Waiting {
    carrier: Carrier,
    device: u64,
    arena: usize,
    command: u64,
    completion: Option<Entry>,
}

pub(crate) struct Endpoint {
    pub device: u64,
    pub order: Vec<usize>,
}
pub(crate) struct FileEndpoint {
    pub device: u64,
    pub name: String,
    pub length: u64,
    pub order: Vec<usize>,
}
struct ReadWaiting {
    device: u64,
    arena: usize,
    completion: Option<Entry>,
}

#[derive(Copy, Clone, Serialize)]
struct Use {
    device: u64,
    command: u64,
    request: u64,
}

#[derive(Serialize)]
struct Handoff {
    arena: u64,
    root: u64,
    reserved_bytes: u64,
    from: Option<Use>,
    to: Use,
}

#[derive(Serialize)]
pub(crate) struct Execution {
    handoffs: Vec<Handoff>,
    peak_working_reserved_bytes: u64,
    fused_consumers: u64,
    elided_operator_rings: u64,
    elided_operator_peak_bytes: u64,
    operator_reserved_bytes_peak: u64,
    pending_record_bytes: usize,
    submission_intervals: u64,
    submission_interval_entries: u64,
    submission_padding_entries: u64,
    submission_control_bytes: usize,
    indexed_predicate_nodes: u64,
    indexed_candidate_pairs: u64,
    identity_join_edges: u64,
    identity_join_rows: u64,
    identity_join_max_sources: u64,
    retained_join_indexes: u64,
    native_filter_regions: u64,
    native_filter_rows: u64,
    index_pruned_source_rows: u64,
    native_filter_reused_rows: u64,
    fused_identity_edges: u64,
    fused_identity_rows: u64,
    identity_workspace_peak_bytes: u64,
}

struct Parked {
    buffer: DeviceBuffer,
    previous: Use,
    used_by_carrier: bool,
}

struct Space {
    arena: Arena,
    capacity: usize,
    pool: RefCell<Option<Rc<Pool>>>,
    retired: Cell<[u64; 5]>,
    returns: Cell<u64>,
    parked: RefCell<Option<Parked>>,
    last_native: Cell<Option<Use>>,
}

impl Space {
    fn stats(&self) -> [u64; 7] {
        let current = self
            .pool
            .borrow()
            .as_ref()
            .map(|pool| pool.stats())
            .unwrap_or([0; 5]);
        let retired = self.retired.get();
        [
            retired[0].max(current[0]),
            retired[1].max(current[1]),
            retired[2].max(current[2]),
            current[3],
            retired[4].saturating_add(current[4]),
            current[1],
            self.returns.get(),
        ]
    }

    fn acquire(
        &self,
        operand: u64,
        wide: bool,
        usage: Use,
    ) -> Result<(Carrier, Option<Handoff>), crate::subring::RingError> {
        let mut event = None;
        let pool = {
            let mut stored = self.pool.borrow_mut();
            if stored.is_none() {
                let (pool, previous) = match self.parked.borrow_mut().take() {
                    Some(parked) => (
                        unsafe {
                            Pool::from_buffer(parked.buffer, self.capacity)
                        }?,
                        Some(parked.previous),
                    ),
                    None => (Pool::new(&self.arena, self.capacity)?, None),
                };
                event = Some(Handoff {
                    arena: self.arena.id(),
                    root: pool.index(),
                    reserved_bytes: pool.stats()[1],
                    from: previous,
                    to: usage,
                });
                *stored = Some(pool);
            }
            stored.as_ref().expect("carrier pool allocated").clone()
        };
        let carrier = pool.acquire(operand, wide, usage.request)?;
        self.last_native.set(Some(usage));
        Ok((carrier, event))
    }

    fn take_idle_pool(&self) -> Option<Pool> {
        let mut stored = self.pool.borrow_mut();
        if stored.as_ref().is_some_and(|pool| {
            Rc::strong_count(pool) == 1 && pool.stats()[3] == 0
        }) {
            let pool = stored.take().expect("idle carrier reservation");
            let pool = match Rc::try_unwrap(pool) {
                Ok(pool) => pool,
                Err(pool) => {
                    *stored = Some(pool);
                    return None;
                }
            };
            let current = pool.stats();
            let retired = self.retired.get();
            self.retired.set([
                retired[0].max(current[0]),
                retired[1].max(current[1]),
                retired[2].max(current[2]),
                0,
                retired[4].saturating_add(current[4]),
            ]);
            return Some(pool);
        }
        None
    }

    fn storage(
        &self,
    ) -> Result<(DeviceBuffer, Option<Use>, bool), crate::subring::RingError>
    {
        if let Some(parked) = self.parked.borrow_mut().take() {
            return Ok((
                parked.buffer,
                Some(parked.previous),
                parked.used_by_carrier,
            ));
        }
        if let Some(pool) = self.take_idle_pool() {
            return Ok((pool.into_buffer(), self.last_native.take(), true));
        }
        let writer = self.arena.allocate()?;
        let length = writer.capacity();
        Ok((writer.zeroed_device(length)?, None, false))
    }

    fn reserved(&self) -> u64 {
        self.pool
            .borrow()
            .as_ref()
            .map_or(0, |pool| pool.stats()[1])
            + self
                .parked
                .borrow()
                .as_ref()
                .map_or(0, |parked| parked.buffer.reserved_bytes().to_u64())
    }

    fn release_idle(&self) {
        if let Some(pool) = self.take_idle_pool() {
            drop(pool);
            self.last_native.set(None);
            self.returns.set(self.returns.get().saturating_add(1));
        }
        if let Some(parked) = self.parked.borrow_mut().take()
            && parked.used_by_carrier
        {
            self.returns.set(self.returns.get().saturating_add(1));
        }
    }
}

/// Each pending request and each completed reader retains its own carrier.
pub struct ComparisonDevice {
    spaces: Vec<Space>,
    ring: SubRing,
    sequence: Cell<u64>,
    endpoints: Vec<Endpoint>,
    next_endpoint: Cell<usize>,
    waiting: RefCell<BTreeMap<u64, Waiting>>,
    peak: Cell<[u64; 3]>,
    files: Vec<FileEndpoint>,
    reads: RefCell<BTreeMap<u64, ReadWaiting>>,
    profiling: Cell<bool>,
    events: RefCell<Vec<Handoff>>,
    working_peak: Cell<u64>,
    unpublished: Cell<bool>,
    consumer_fusion: Cell<bool>,
    consumer_counts: Cell<[u64; 4]>,
    submission_limit: Cell<usize>,
    submission: RefCell<Option<crate::subring::SubmissionInterval>>,
    submission_counts: Cell<[u64; 3]>,
    index_specialization: Cell<bool>,
    index_counts: Cell<[u64; 2]>,
    native_predicates: Cell<bool>,
    identity_counts: Cell<[u64; 4]>,
    selection_counts: Cell<[u64; 4]>,
    chain_counts: Cell<[u64; 3]>,
}

impl ComparisonDevice {
    pub(crate) fn new(
        spaces: Vec<(Arena, usize)>,
        endpoints: Vec<Endpoint>,
        files: Vec<FileEndpoint>,
        ring: SubRing,
    ) -> Self {
        let spaces = spaces
            .into_iter()
            .map(|(arena, capacity)| Space {
                arena,
                capacity,
                pool: RefCell::new(None),
                retired: Cell::new([0; 5]),
                returns: Cell::new(0),
                parked: RefCell::new(None),
                last_native: Cell::new(None),
            })
            .collect();
        Self {
            spaces,
            endpoints,
            next_endpoint: Cell::new(0),
            ring,
            sequence: Cell::new(0),
            waiting: RefCell::new(BTreeMap::new()),
            peak: Cell::new([0; 3]),
            files,
            reads: RefCell::new(BTreeMap::new()),
            profiling: Cell::new(false),
            events: RefCell::new(Vec::new()),
            working_peak: Cell::new(0),
            unpublished: Cell::new(false),
            consumer_fusion: Cell::new(false),
            consumer_counts: Cell::new([0; 4]),
            submission_limit: Cell::new(0),
            submission: RefCell::new(None),
            submission_counts: Cell::new([0; 3]),
            index_specialization: Cell::new(true),
            index_counts: Cell::new([0; 2]),
            native_predicates: Cell::new(true),
            identity_counts: Cell::new([0; 4]),
            selection_counts: Cell::new([0; 4]),
            chain_counts: Cell::new([0; 3]),
        }
    }

    pub(crate) fn begin_execution(
        &self,
        profile: bool,
        fusion: bool,
        submission_span: usize,
        index_specialization: bool,
        native_predicates: bool,
    ) {
        self.close_interval();
        self.profiling.set(profile);
        self.events.borrow_mut().clear();
        self.working_peak.set(0);
        self.consumer_fusion.set(fusion);
        self.consumer_counts.set([0; 4]);
        self.submission_limit
            .set(submission_span.min(self.ring.capacity()));
        self.submission_counts.set([0; 3]);
        self.index_specialization.set(index_specialization);
        self.index_counts.set([0; 2]);
        self.native_predicates.set(native_predicates);
        self.identity_counts.set([0; 4]);
        self.selection_counts.set([0; 4]);
        self.chain_counts.set([0; 3]);
    }

    pub(crate) fn end_execution(&self) -> Option<Execution> {
        self.close_interval();
        self.profiling.replace(false).then(|| Execution {
            handoffs: core::mem::take(&mut *self.events.borrow_mut()),
            peak_working_reserved_bytes: self.working_peak.get(),
            fused_consumers: self.consumer_counts.get()[0],
            elided_operator_rings: self.consumer_counts.get()[1],
            elided_operator_peak_bytes: self.consumer_counts.get()[2],
            operator_reserved_bytes_peak: self.consumer_counts.get()[3],
            pending_record_bytes: core::mem::size_of::<PendingComparison<'_>>(),
            submission_intervals: self.submission_counts.get()[0],
            submission_interval_entries: self.submission_counts.get()[1]
                - self.submission_counts.get()[2],
            submission_padding_entries: self.submission_counts.get()[2],
            submission_control_bytes: core::mem::size_of::<
                Option<crate::subring::SubmissionInterval>,
            >(),
            indexed_predicate_nodes: self.index_counts.get()[0],
            indexed_candidate_pairs: self.index_counts.get()[1],
            identity_join_edges: self.identity_counts.get()[0],
            identity_join_rows: self.identity_counts.get()[1],
            identity_join_max_sources: self.identity_counts.get()[2],
            retained_join_indexes: self.identity_counts.get()[3],
            native_filter_regions: self.selection_counts.get()[0],
            native_filter_rows: self.selection_counts.get()[1],
            index_pruned_source_rows: self.selection_counts.get()[2],
            native_filter_reused_rows: self.selection_counts.get()[3],
            fused_identity_edges: self.chain_counts.get()[0],
            fused_identity_rows: self.chain_counts.get()[1],
            identity_workspace_peak_bytes: self.chain_counts.get()[2],
        })
    }

    pub(crate) fn index_specialization(&self) -> bool {
        self.index_specialization.get()
    }

    pub(crate) fn native_predicates(&self) -> bool {
        self.native_predicates.get()
    }

    pub(crate) fn indexed_predicates(&self, nodes: usize, pairs: u64) {
        let mut counts = self.index_counts.get();
        counts[0] = counts[0].saturating_add(nodes.to_u64());
        counts[1] = counts[1].saturating_add(pairs);
        self.index_counts.set(counts);
    }

    pub(crate) fn consumer_fusion(&self) -> bool {
        self.consumer_fusion.get()
    }

    pub(crate) fn native_filter(&self, rows: usize) {
        let mut counts = self.selection_counts.get();
        counts[0] += 1;
        counts[1] += rows.to_u64();
        self.selection_counts.set(counts);
    }

    pub(crate) fn index_pruned_source(&self, rows: usize) {
        let mut counts = self.selection_counts.get();
        counts[2] += rows.to_u64();
        self.selection_counts.set(counts);
    }

    pub(crate) fn native_filter_reuse(&self, rows: usize) {
        let mut counts = self.selection_counts.get();
        counts[3] += rows.to_u64();
        self.selection_counts.set(counts);
    }

    pub(crate) fn retained_join_index(&self) {
        let mut counts = self.identity_counts.get();
        counts[3] += 1;
        self.identity_counts.set(counts);
    }

    pub(crate) fn identity_join(&self, rows: u64, sources: usize) {
        let mut counts = self.identity_counts.get();
        counts[0] += 1;
        counts[1] = counts[1].saturating_add(rows);
        counts[2] = counts[2].max(sources.to_u64());
        self.identity_counts.set(counts);
    }

    pub(crate) fn fused_consumer(&self) {
        self.fused_consumers(1);
    }

    pub(crate) fn fused_consumers(&self, rows: u64) {
        let mut counts = self.consumer_counts.get();
        counts[0] = counts[0].saturating_add(rows);
        self.consumer_counts.set(counts);
    }

    pub(crate) fn identity_chain(&self, edges: usize, rows: u64, bytes: usize) {
        let mut counts = self.chain_counts.get();
        counts[0] += edges.to_u64();
        counts[1] = counts[1].saturating_add(rows);
        counts[2] = counts[2].max(bytes.to_u64());
        self.chain_counts.set(counts);
    }

    pub(crate) fn operator_storage(&self, elided: bool, bytes: usize) {
        let mut counts = self.consumer_counts.get();
        if elided {
            counts[1] += 1;
            counts[2] = counts[2].max(bytes.to_u64());
        } else {
            counts[3] = counts[3].max(bytes.to_u64());
        }
        self.consumer_counts.set(counts);
    }

    fn record(&self, event: Option<Handoff>, active_storage: u64) {
        if self.profiling.get() {
            if let Some(event) = event {
                self.events.borrow_mut().push(event);
            }
            let current = self.spaces.iter().map(Space::reserved).sum::<u64>()
                + active_storage;
            self.working_peak.set(self.working_peak.get().max(current));
        }
    }

    pub fn capacity(&self) -> usize {
        self.ring.capacity()
    }

    pub(crate) fn stats(&self) -> [u64; 7] {
        let mut total = [0u64; 7];
        total[..3].copy_from_slice(&self.peak.get());
        for space in &self.spaces {
            let current = space.stats();
            for index in 3..7 {
                total[index] = total[index].saturating_add(current[index]);
            }
        }
        total
    }

    pub(crate) fn space_stats(&self) -> Vec<[u64; 7]> {
        self.spaces.iter().map(Space::stats).collect()
    }

    pub(crate) fn release_idle(&self) {
        for space in &self.spaces {
            space.release_idle();
        }
    }

    fn acquire(
        &self,
        endpoint: &Endpoint,
        operand: u64,
        wide: bool,
        request: u64,
    ) -> Result<(usize, Carrier), crate::subring::RingError> {
        for &index in &endpoint.order {
            let space = &self.spaces[index];
            let usage = Use {
                device: endpoint.device,
                command: if wide { WIDE_COMPARE } else { LEASED_COMPARE },
                request,
            };
            match space.acquire(operand, wide, usage) {
                Ok((carrier, event)) => {
                    self.record(event, 0);
                    let mut current = [0u64; 3];
                    for space in &self.spaces {
                        if let Some(pool) = space.pool.borrow().as_ref() {
                            let stats = pool.stats();
                            current[0] += stats[3];
                            current[1] += stats[1];
                            current[2] += stats[2];
                        }
                    }
                    let peak = self.peak.get();
                    self.peak
                        .set(core::array::from_fn(|i| peak[i].max(current[i])));
                    return Ok((index, carrier));
                }
                Err(crate::subring::RingError::Exhausted) => continue,
                Err(error) => return Err(error),
            }
        }
        Err(crate::subring::RingError::Exhausted)
    }

    fn reap(&self) -> SqlResult<()> {
        while let Some(completion) = self.ring.take_completion() {
            if completion.command == FILE_READ
                && completion.device >= FILE_DEVICE
            {
                let mut reads = self.reads.borrow_mut();
                let waiting =
                    reads.get_mut(&completion.request).ok_or_else(|| {
                        SqlError::new(
                            "XX000",
                            "Storage completion requires its pending request",
                        )
                    })?;
                if waiting.device != completion.device
                    || waiting.arena.to_u64() != completion.arguments[0]
                {
                    return Err(SqlError::new(
                        "XX000",
                        "Storage completion requires its submitted device and arena",
                    ));
                }
                waiting.completion = Some(completion);
                continue;
            }
            if completion.device < DEVICE
                || completion.device - DEVICE >= self.endpoints.len().to_u64()
                || !matches!(completion.command, LEASED_COMPARE | WIDE_COMPARE)
            {
                return Err(SqlError::new(
                    "XX000",
                    "Native completion requires matching device and command",
                ));
            }
            if let Some(waiting) =
                self.waiting.borrow_mut().get_mut(&completion.request)
            {
                if waiting.device != completion.device
                    || waiting.command != completion.command
                    || waiting.arena.to_u64() != completion.arguments[0]
                {
                    return Err(SqlError::new(
                        "XX000",
                        "Native completion requires its submitted command",
                    ));
                }
                waiting.completion = Some(completion);
            }
        }
        Ok(())
    }

    pub fn submit(
        &self,
        left: u64,
        right: u64,
    ) -> SqlResult<PendingComparison<'_>> {
        self.submit_with_interval(left, right, self.submission_limit.get())
    }

    fn submit_with_interval(
        &self,
        left: u64,
        right: u64,
        interval_limit: usize,
    ) -> SqlResult<PendingComparison<'_>> {
        let wide = left >= 1 << 56 || right >= 1 << 56;
        let command = if wide { WIDE_COMPARE } else { LEASED_COMPARE };
        self.reap()?;
        let request = self.sequence.get().checked_add(1).ok_or_else(|| {
            SqlError::new("54000", "Native request sequence exhausted")
        })?;
        self.sequence.set(request);
        let mut selected = None;
        for distance in 0..self.endpoints.len() {
            let index =
                (self.next_endpoint.get() + distance) % self.endpoints.len();
            match self.acquire(&self.endpoints[index], left, wide, request) {
                Ok((space, carrier)) => {
                    selected = Some((index, space, carrier));
                    break;
                }
                Err(crate::subring::RingError::Exhausted) => continue,
                Err(error) => return Err(allocation(error)),
            }
        }
        let (endpoint, space, carrier) = selected
            .ok_or_else(|| allocation(crate::subring::RingError::Exhausted))?;
        self.next_endpoint
            .set((endpoint + 1) % self.endpoints.len());
        let transfer = unsafe { carrier.handoff() }.map_err(allocation)?;
        let entry = Entry {
            request,
            device: self.endpoints[endpoint].device,
            command,
            arguments: [
                transfer[0],
                transfer[1],
                space.to_u64() << 32 | transfer[2],
                right,
            ],
        };
        self.waiting.borrow_mut().insert(
            request,
            Waiting {
                carrier,
                device: entry.device,
                arena: space,
                command,
                completion: None,
            },
        );
        let outcome = if interval_limit > 1 {
            self.submit_interval(entry, interval_limit)
        } else {
            self.ring.submit(entry).map_err(|_| {
                SqlError::new(
                    "53200",
                    "Native submission requires queue credit",
                )
            })
        };
        if let Err(error) = outcome {
            self.waiting.borrow_mut().remove(&request);
            drop(
                unsafe {
                    Remote::attach(&self.spaces[space].arena, transfer, request)
                }
                .map_err(allocation)?,
            );
            return Err(error);
        }
        self.unpublished.set(true);
        Ok(PendingComparison {
            device: self,
            request,
            active: true,
        })
    }

    fn publish(&self) -> SqlResult<()> {
        self.close_interval();
        if self.unpublished.get() {
            let entry = Entry {
                request: self.sequence.get(),
                device: 0,
                command: PUBLISH,
                arguments: [0; 4],
            };
            while self.ring.submit(entry).is_err() {
                self.reap()?;
                core::hint::spin_loop();
            }
            self.unpublished.set(false);
        }
        Ok(())
    }

    fn submit_interval(&self, entry: Entry, limit: usize) -> SqlResult<()> {
        let mut current = self.submission.borrow_mut();
        if current
            .as_ref()
            .is_none_or(|interval| interval.remaining() == 0)
        {
            *current = None;
            let interval = loop {
                match self.ring.reserve_submissions(limit) {
                    Ok(interval) => break interval,
                    Err(crate::subring::RingError::Exhausted) => {
                        self.reap()?;
                        core::hint::spin_loop();
                    }
                    Err(error) => return Err(allocation(error)),
                }
            };
            let mut counts = self.submission_counts.get();
            counts[0] += 1;
            counts[1] += interval.remaining().to_u64();
            self.submission_counts.set(counts);
            *current = Some(interval);
        }
        current
            .as_mut()
            .expect("owned submission interval")
            .push(entry)
            .map_err(|_| {
                SqlError::new(
                    "53200",
                    "Native submission requires its reserved position",
                )
            })
    }

    fn close_interval(&self) {
        if let Some(interval) = self.submission.borrow_mut().take() {
            let mut counts = self.submission_counts.get();
            counts[2] += interval.remaining().to_u64();
            self.submission_counts.set(counts);
            drop(interval);
        }
    }

    pub fn equal(&self, left: u64, right: u64) -> SqlResult<bool> {
        self.close_interval();
        self.submit_with_interval(left, right, 0)?.finish()?.value()
    }

    pub(crate) fn read_source(
        &self,
        name: &str,
        mut consume: impl FnMut(&[u8]) -> SqlResult<()>,
    ) -> SqlResult<()> {
        self.publish()?;
        let file = self.files.iter().find(|file| file.name == name)
            .ok_or_else(|| SqlError::new("58P01", alloc::format!("Storage source {name} requires a published file endpoint")))?;
        let mut position = 0u64;
        while position < file.length {
            self.reap()?;
            let mut chosen = None;
            for &arena in &file.order {
                match self.spaces[arena].storage() {
                    Ok((buffer, previous, used_by_carrier)) => {
                        chosen =
                            Some((arena, buffer, previous, used_by_carrier));
                        break;
                    }
                    Err(crate::subring::RingError::Exhausted) => continue,
                    Err(error) => return Err(allocation(error)),
                }
            }
            let (arena, buffer, previous, used_by_carrier) = chosen
                .ok_or_else(|| {
                    allocation(crate::subring::RingError::Exhausted)
                })?;
            let offset = buffer.pointer().align_offset(FILE_ALIGN);
            let available =
                buffer.len().saturating_sub(offset) / FILE_ALIGN * FILE_ALIGN;
            if available == 0 {
                return Err(allocation(crate::subring::RingError::Geometry));
            }
            let requested = (file.length - position)
                .min(available.to_u64())
                .to_usize_or_max();
            let requested = requested.next_multiple_of(FILE_ALIGN);
            let request =
                self.sequence.get().checked_add(1).ok_or_else(|| {
                    SqlError::new("54000", "Device request sequence exhausted")
                })?;
            self.sequence.set(request);
            let usage = Use {
                device: file.device,
                command: FILE_READ,
                request,
            };
            self.record(
                Some(Handoff {
                    arena: self.spaces[arena].arena.id(),
                    root: buffer.index(),
                    reserved_bytes: buffer.reserved_bytes().to_u64(),
                    from: previous,
                    to: usage,
                }),
                buffer.reserved_bytes().to_u64(),
            );
            let transfer = unsafe { buffer.handoff_range(offset + requested) }
                .map_err(allocation)?;
            let entry = Entry {
                request,
                device: file.device,
                command: FILE_READ,
                arguments: [
                    transfer.0,
                    transfer.1,
                    arena.to_u64() << 32 | offset.to_u64(),
                    position,
                ],
            };
            self.reads.borrow_mut().insert(
                request,
                ReadWaiting {
                    device: file.device,
                    arena,
                    completion: None,
                },
            );
            if self.ring.submit(entry).is_err() {
                self.reads.borrow_mut().remove(&request);
                drop(
                    unsafe {
                        self.spaces[arena]
                            .arena
                            .attach_device(transfer.0, transfer.1)
                    }
                    .map_err(allocation)?,
                );
                return Err(SqlError::new(
                    "53200",
                    "Storage submission requires queue credit",
                ));
            }
            let completion = loop {
                self.reap()?;
                let completion = self
                    .reads
                    .borrow()
                    .get(&request)
                    .and_then(|waiting| waiting.completion);
                if let Some(completion) = completion {
                    self.reads.borrow_mut().remove(&request);
                    break completion;
                }
                core::hint::spin_loop();
            };
            if completion.arguments[2] != 0 {
                return Err(SqlError::new(
                    "58000",
                    alloc::format!(
                        "Storage read status {}",
                        completion.arguments[2]
                    ),
                ));
            }
            let received = usize::try_from(completion.arguments[1])
                .map_err(|_| allocation(crate::subring::RingError::Geometry))?;
            if received == 0
                || received > requested
                || received.to_u64() > file.length - position
            {
                return Err(SqlError::new(
                    "58000",
                    "Storage read requires its published file extent",
                ));
            }
            // Both device retirement and CQ publication precede this borrowed
            // read.
            let bytes = unsafe {
                core::slice::from_raw_parts(
                    buffer.pointer().add(offset),
                    received,
                )
            };
            consume(bytes)?;
            position += received.to_u64();
            if position < file.length
                && !position.is_multiple_of(FILE_ALIGN.to_u64())
            {
                return Err(SqlError::new(
                    "58000",
                    "Storage continuation requires an aligned file offset",
                ));
            }
            *self.spaces[arena].parked.borrow_mut() = Some(Parked {
                buffer,
                previous: usage,
                used_by_carrier,
            });
        }
        Ok(())
    }
}

pub struct PendingComparison<'a> {
    device: &'a ComparisonDevice,
    request: u64,
    active: bool,
}

impl PendingComparison<'_> {
    pub fn finish(mut self) -> SqlResult<ComparisonResult> {
        self.device.publish()?;
        loop {
            let ready = self
                .device
                .waiting
                .borrow()
                .get(&self.request)
                .and_then(|waiting| waiting.completion)
                .is_some();
            if ready {
                let waiting = self
                    .device
                    .waiting
                    .borrow_mut()
                    .remove(&self.request)
                    .expect("pending comparison");
                self.active = false;
                let completion =
                    waiting.completion.expect("completed comparison");
                if completion.arguments[2] != 0 {
                    return Err(SqlError::new(
                        "58000",
                        alloc::format!(
                            "Native comparison completion status {}",
                            completion.arguments[2]
                        ),
                    ));
                }
                return Ok(ComparisonResult {
                    carrier: waiting.carrier,
                    wide: waiting.command == WIDE_COMPARE,
                });
            }
            self.device.reap()?;
            core::hint::spin_loop();
        }
    }
}

impl Drop for PendingComparison<'_> {
    fn drop(&mut self) {
        if self.active {
            if let Err(error) = self.device.publish() {
                ::wasm_direct_core::tracing::warn!(
                    "failed to publish the device: {error}"
                );
            }
            self.device.waiting.borrow_mut().remove(&self.request);
        }
    }
}

/// Retains completed bytes for every downstream consumer until its last drop.
pub struct ComparisonResult {
    carrier: Carrier,
    wide: bool,
}

impl ComparisonResult {
    pub fn value(&self) -> SqlResult<bool> {
        match self.carrier.result_byte() {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(SqlError::new(
                "XX000",
                "Native response requires the equality byte encoding",
            )),
        }
    }

    pub fn atomic_return(&self) -> [u8; 8] {
        self.carrier.read(16)
    }

    pub fn second_atomic_return(&self) -> Option<[u8; 8]> {
        self.wide.then(|| self.carrier.read(24))
    }

    pub fn duplicate(&self) -> SqlResult<Self> {
        Ok(Self {
            carrier: self.carrier.duplicate().map_err(allocation)?,
            wide: self.wide,
        })
    }
}
