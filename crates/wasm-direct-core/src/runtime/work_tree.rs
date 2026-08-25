extern crate alloc;

use alloc::{rc::Rc, vec::Vec};
use core::{cell::Cell, mem::ManuallyDrop, pin::Pin};

use portable_atomic::{AtomicU64, Ordering};
use slab::Slab;

use crate::primitive::{Primitive, ShortPrimitive};

use super::{
    waker::{WakeInboxOwner, WakeTokenRef},
    work::{Work, WorkBuilder, WorkCall, WorkState},
    work_id::{RawWorkId, WorkId},
};

const NIL: RawWorkId = WorkId::NIL.0;

static NEXT_RUNTIME_GENERATION: AtomicU64 = AtomicU64::new(1);

#[inline]
const fn unwrap_id(id: RawWorkId) -> Option<RawWorkId> {
    if id == NIL { None } else { Some(id) }
}

#[inline]
fn decode_external_id(id: WorkId) -> (RawWorkId, bool) {
    if id.0 < RawWorkId::ZERO {
        let slot = -i64::from(id.0) - 1;
        // SAFETY: A negative `i32` decodes into `0..=i32::MAX`.
        (
            unsafe { RawWorkId::from_usize_unchecked(slot as usize) },
            true,
        )
    } else {
        (id.0, false)
    }
}

#[inline]
fn encode_external_id(slot: RawWorkId, leased: bool) -> WorkId {
    debug_assert!(slot >= RawWorkId::ZERO);
    if leased {
        WorkId((-i64::from(slot) - 1) as RawWorkId)
    } else {
        WorkId(slot)
    }
}

#[derive(Copy, Debug, PartialEq, Eq)]
#[derive_const(Clone)]
struct LeaseOwner {
    generation: u64,
    slot: WorkId,
}

#[derive(Copy, Debug, PartialEq, Eq)]
#[derive_const(Clone)]
pub(super) enum WorkPollAction {
    Garbage,
    None,
    Queue,
}

const ENTRY_CLOSING: u8 = 1 << 0;
const ENTRY_COMPLETE: u8 = 1 << 1;
const ENTRY_EXECUTED: u8 = 1 << 2;
const ENTRY_LEASED: u8 = 1 << 3;
const ENTRY_POLLING: u8 = 1 << 4;

#[derive(Debug)]
struct Entry {
    value: ManuallyDrop<Work>,
    flags: u8,
    prev: RawWorkId,
    next: RawWorkId,
    parent: RawWorkId,
    child_first: RawWorkId,
    child_last: RawWorkId,
}

impl Entry {
    #[inline]
    fn is_closing(&self) -> bool {
        self.flags & ENTRY_CLOSING != 0
    }

    #[inline]
    fn is_complete(&self) -> bool {
        self.flags & ENTRY_COMPLETE != 0
    }

    #[inline]
    fn is_live(&self) -> bool {
        self.flags & (ENTRY_CLOSING | ENTRY_COMPLETE) == 0
    }

    #[inline]
    fn is_polling(&self) -> bool {
        self.flags & ENTRY_POLLING != 0
    }

    #[inline]
    fn work(&self) -> Option<&Work> {
        self.is_live().then(|| &*self.value)
    }

    #[inline]
    fn work_mut(&mut self) -> Option<&mut Work> {
        self.is_live().then(|| &mut *self.value)
    }

    #[inline]
    fn take_work(&mut self) -> Option<Work> {
        if !self.is_live() {
            return None;
        }
        self.flags = (self.flags | ENTRY_CLOSING) & !ENTRY_POLLING;
        // SAFETY: The live value is moved exactly once before this entry can
        // become closing or complete.
        Some(unsafe { ManuallyDrop::take(&mut self.value) })
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        if self.is_live() {
            // SAFETY: Live entries still own their work value.
            unsafe { ManuallyDrop::drop(&mut self.value) }
        }
    }
}

#[derive(Copy, Debug, PartialEq, Eq)]
#[derive_const(Clone)]
enum LeasePhase {
    Active,
    Closing,
    Complete,
    Finished,
}

#[derive(Debug)]
struct LeaseGeneration {
    phase: Cell<LeasePhase>,
}

#[derive(Debug)]
struct LeaseRecord {
    generation: u64,
    parent: WorkId,
    state: Rc<LeaseGeneration>,
}

#[derive(Copy, Debug, PartialEq, Eq)]
#[derive_const(Clone)]
pub(super) enum WorkLeaseError {
    AlreadyLeased,
    GenerationExhausted,
    Ineligible,
    Missing,
    Nil,
    NotDirectChild,
    NotTerminated,
    ParentMismatch,
    RuntimeMismatch,
    StaleGeneration,
}

pub(super) struct WorkLease {
    pub(super) generation: u64,
    pub(super) id: WorkId,
    pub(super) parent: WorkId,
    pub(super) slot: WorkId,
    runtime_generation: u64,
    state: Rc<LeaseGeneration>,
}

impl WorkLease {
    #[inline]
    pub(super) fn is_finished(&self) -> bool {
        self.state.phase.get() == LeasePhase::Finished
    }

    #[inline]
    pub(super) fn is_active(&self) -> bool {
        self.state.phase.get() == LeasePhase::Active
    }

    #[inline]
    pub(super) const fn runtime_generation(&self) -> u64 {
        self.runtime_generation
    }
}

pub(super) struct InsertedWork {
    pub(super) id: WorkId,
    pub(super) slot: WorkId,
}

#[derive(Copy)]
#[derive_const(Clone)]
pub(super) struct WorkInsertion {
    leased_namespace: bool,
    parent: WorkId,
    root: bool,
}

#[derive(Debug)]
pub(super) struct DetachedWork {
    pub(super) id: WorkId,
    pub(super) work: Work,
    pub(super) terminated: bool,
}

#[derive(Debug)]
pub(super) struct ClosingSubtree {
    ids: Vec<WorkId>,
    pub(super) target: WorkId,
    works: Vec<DetachedWork>,
}

impl ClosingSubtree {
    #[inline]
    pub(super) fn contains(&self, id: WorkId) -> bool {
        self.ids.contains(&id)
    }

    #[inline]
    pub(super) fn is_empty(&self) -> bool {
        self.works.is_empty()
    }

    #[inline]
    pub(super) fn pop(&mut self) -> Option<DetachedWork> {
        let work = self.works.pop()?;
        let id = self.ids.pop();
        debug_assert_eq!(id, Some(work.id));
        Some(work)
    }

    #[inline]
    pub(super) fn last_mut(&mut self) -> Option<&mut DetachedWork> {
        self.works.last_mut()
    }

    #[inline]
    pub(super) fn push(&mut self, work: DetachedWork) {
        self.ids.push(work.id);
        self.works.push(work)
    }
}

pub(super) struct PreparedLease {
    pub(super) closing: Vec<ClosingSubtree>,
    pub(super) scrub: bool,
}

#[derive(Debug)]
pub struct WorkTree {
    complete_owners: Vec<Option<LeaseOwner>>,
    entries: Slab<Entry>,
    generations: Vec<u64>,
    leases: Vec<Option<LeaseRecord>>,
    next_generation: Option<u64>,
    pending: Vec<ClosingSubtree>,
    remove_stack: Vec<RawWorkId>,
    runtime_generation: Option<u64>,
    shutting_down: bool,
    wake_inbox: Option<WakeInboxOwner>,
    wake_tokens: Vec<Option<WakeTokenRef>>,
}

impl Default for WorkTree {
    fn default() -> Self {
        Self::with_capacity(32)
    }
}

impl WorkTree {
    fn with_capacity(capacity: RawWorkId) -> Self {
        Self {
            complete_owners: Vec::new(),
            entries: Slab::with_capacity(capacity.to_usize()),
            generations: Vec::new(),
            leases: Vec::new(),
            next_generation: Some(1),
            pending: Vec::new(),
            remove_stack: Vec::new(),
            runtime_generation: None,
            shutting_down: false,
            wake_inbox: None,
            wake_tokens: Vec::new(),
        }
    }

    fn allocate_runtime_generation(&mut self) -> Option<u64> {
        if let Some(generation) = self.runtime_generation {
            return Some(generation);
        }
        let generation = NEXT_RUNTIME_GENERATION
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |generation| {
                generation.checked_add(1)
            })
            .ok()?;
        self.runtime_generation = Some(generation);
        Some(generation)
    }

    fn allocate_work_generation(&mut self, slot: WorkId) -> Option<u64> {
        let index = slot.0.to_usize();
        if let Some(&generation) = self.generations.get(index)
            && generation != 0
        {
            return Some(generation);
        }
        let generation = self.next_generation?;
        self.next_generation = generation.checked_add(1);
        if self.generations.len() <= index {
            self.generations.resize(index + 1, 0)
        }
        self.generations[index] = generation;
        Some(generation)
    }

    #[inline]
    fn work_generation(&self, slot: WorkId) -> u64 {
        self.generations
            .get(slot.0.to_usize())
            .copied()
            .unwrap_or(0)
    }

    fn entry_slot(&self, id: WorkId) -> Option<&Entry> {
        debug_assert!(id.0 >= RawWorkId::ZERO);
        self.entries.get(id.0.to_usize())
    }

    fn entry_slot_mut(&mut self, id: WorkId) -> Option<&mut Entry> {
        debug_assert!(id.0 >= RawWorkId::ZERO);
        self.entries.get_mut(id.0.to_usize())
    }

    fn entry(&self, id: WorkId) -> Option<&Entry> {
        let (slot, leased) = decode_external_id(id);
        let entry = self.entries.get(slot.to_usize())?;
        ((entry.flags & ENTRY_LEASED != 0) == leased).then_some(entry)
    }

    fn mark_closing(&mut self, slot: WorkId) {
        if self.runtime_generation.is_none() {
            return;
        }
        if let Some(Some(record)) = self.leases.get(slot.0.to_usize()) {
            record.state.phase.set(LeasePhase::Closing)
        }
    }

    fn mark_complete(&mut self, slot: WorkId) {
        if self.runtime_generation.is_none() {
            return;
        }
        let Some(entry) = self.entry_slot(slot) else {
            return;
        };
        if let Some(Some(record)) = self.leases.get(slot.0.to_usize())
            && record.generation == self.work_generation(slot)
        {
            record.state.phase.set(LeasePhase::Complete)
        }
    }

    fn mark_identity_finished(&self, id: WorkId) {
        if self.runtime_generation.is_none() {
            return;
        }
        if let Some(Some(record)) = self.leases.get(id.0.to_usize()) {
            record.state.phase.set(LeasePhase::Finished)
        }
    }

    fn finish_identity(&mut self, id: WorkId) {
        if self.runtime_generation.is_none() {
            return;
        }
        self.mark_identity_finished(id);
        if let Some(record) =
            self.leases.get_mut(id.0.to_usize()).and_then(Option::take)
        {
            drop(record)
        }
        while matches!(self.leases.last(), Some(None)) {
            self.leases.pop();
        }
        if let Some(token) = self
            .wake_tokens
            .get_mut(id.0.to_usize())
            .and_then(Option::take)
        {
            drop(token)
        }
        let index = id.0.to_usize();
        if let Some(generation) = self.generations.get_mut(index) {
            *generation = 0
        }
        while self.generations.last() == Some(&0) {
            self.generations.pop();
        }
        if let Some(owner) = self.complete_owners.get_mut(index) {
            *owner = None
        }
        while matches!(self.complete_owners.last(), Some(None)) {
            self.complete_owners.pop();
        }
    }

    fn lease_owner(&self, slot: WorkId) -> Option<LeaseOwner> {
        let mut cursor = slot;
        let mut owner = None;
        loop {
            let entry = self.entry_slot(cursor)?;
            let generation = self.work_generation(cursor);
            if matches!(
                self.leases.get(cursor.0.to_usize()),
                Some(Some(record))
                    if record.generation == generation
                        && record.state.phase.get() != LeasePhase::Finished
            ) {
                owner = Some(LeaseOwner {
                    generation,
                    slot: cursor,
                })
            }
            let Some(parent) = unwrap_id(entry.parent) else {
                break;
            };
            cursor = WorkId(parent)
        }
        owner
    }

    fn has_lease(&self, slot: WorkId) -> bool {
        let Some(entry) = self.entry_slot(slot) else {
            return false;
        };
        matches!(
            self.leases.get(slot.0.to_usize()),
            Some(Some(record))
                if record.generation == self.work_generation(slot)
                    && record.state.phase.get() != LeasePhase::Finished
        )
    }

    fn has_leased_ancestor(&self, slot: WorkId) -> bool {
        let Some(entry) = self.entry_slot(slot) else {
            return false;
        };
        let mut parent = entry.parent;
        while let Some(parent_id) = unwrap_id(parent) {
            let parent_id = WorkId(parent_id);
            if self.has_lease(parent_id) {
                return true;
            }
            let Some(entry) = self.entry_slot(parent_id) else {
                return false;
            };
            parent = entry.parent
        }
        false
    }

    fn collect_preorder(&mut self, target: WorkId) -> Option<Vec<WorkId>> {
        if self.entry_slot(target).is_none() {
            return None;
        }
        debug_assert!(self.remove_stack.is_empty());
        self.remove_stack.push(target.0);
        let mut ids = Vec::new();
        while let Some(id) = self.remove_stack.pop() {
            let entry = self.entries.get(id.to_usize())?;
            ids.push(WorkId(id));
            let mut child = entry.child_first;
            while let Some(child_id) = unwrap_id(child) {
                self.remove_stack.push(child_id);
                child = self.entries[child_id.to_usize()].next;
            }
        }
        Some(ids)
    }

    fn seal_subtree(
        &mut self,
        target: WorkId,
        ids: Vec<WorkId>,
    ) -> Result<ClosingSubtree, WorkLeaseError> {
        if ids.iter().any(|&id| {
            !self
                .entry_slot(id)
                .is_some_and(|entry| entry.is_live() && !entry.is_polling())
        }) {
            return Err(WorkLeaseError::StaleGeneration);
        }

        let mut works = Vec::with_capacity(ids.len());
        for &id in &ids {
            let entry = self.entry_slot_mut(id).unwrap();
            let work = entry.take_work().unwrap();
            works.push(DetachedWork {
                id,
                work,
                terminated: false,
            });
            self.mark_closing(id)
        }
        Ok(ClosingSubtree { ids, target, works })
    }

    fn take_pending_in(
        &mut self,
        ids: &[WorkId],
    ) -> Vec<(usize, ClosingSubtree)> {
        let mut closing = Vec::new();
        let mut index = 0;
        while index < self.pending.len() {
            let target = self.pending[index].target;
            if let Some(order) = ids.iter().position(|&id| id == target) {
                closing.push((order, self.pending.swap_remove(index)))
            } else {
                index += 1
            }
        }
        closing
    }

    fn prepare_live_subtree(
        &mut self,
        target: WorkId,
        ids: Vec<WorkId>,
    ) -> Result<PreparedLease, WorkLeaseError> {
        let mut nested = self.take_pending_in(&ids);
        if ids.iter().any(|&id| match self.entry_slot(id) {
            Some(entry) if entry.is_closing() => {
                !nested.iter().any(|(_, closing)| closing.contains(id))
            }
            Some(entry) if entry.is_polling() => true,
            Some(entry) if entry.is_complete() => entry.child_first != NIL,
            Some(entry) if entry.is_live() => false,
            Some(_) | None => true,
        }) {
            self.pending
                .extend(nested.into_iter().map(|(_, closing)| closing));
            return Err(WorkLeaseError::StaleGeneration);
        }
        nested.sort_by(|(left, _), (right, _)| right.cmp(left));
        let live = ids
            .iter()
            .copied()
            .filter(|&id| {
                self.entry_slot(id)
                    .is_some_and(|entry| entry.is_live() && !entry.is_polling())
            })
            .collect::<Vec<_>>();
        let scrub = !live.is_empty();
        let main = if !scrub {
            None
        } else {
            match self.seal_subtree(target, live) {
                Ok(closing) => Some(closing),
                Err(error) => {
                    self.pending
                        .extend(nested.into_iter().map(|(_, closing)| closing));
                    return Err(error);
                }
            }
        };
        let mut finished_owner = None;
        for &id in ids.iter().rev() {
            let owner = self
                .entry_slot(id)
                .is_some_and(Entry::is_complete)
                .then(|| {
                    self.complete_owners[id.0.to_usize()]
                        .expect("missing complete owner")
                });
            if let Some(owner) = owner {
                self.detach_complete_leaf(id);
                if id == target && owner.slot == id {
                    finished_owner = Some(owner)
                }
            }
        }
        if let Some(owner) = finished_owner {
            self.finish_owner_tombstones(owner)
        }
        let mut closing = nested
            .into_iter()
            .map(|(_, closing)| closing)
            .collect::<Vec<_>>();
        if let Some(main) = main {
            closing.push(main)
        }
        Ok(PreparedLease { closing, scrub })
    }

    /// # Safety
    ///
    /// The work's lifetime should be handled carefully.
    #[inline]
    pub(super) unsafe fn get<'a>(
        &self,
        work_id: WorkId,
    ) -> Option<Pin<&'a Work>> {
        let entry = self.entry(work_id)?;
        if entry.is_polling() {
            return None;
        }
        let work = entry.work()?;
        // SAFETY: The work remains in its live slot.
        Some(unsafe {
            Pin::new_unchecked(super::utils::erase_lifetime_ref(work))
        })
    }

    /// # Safety
    ///
    /// The work's lifetime should be handled carefully. `work_id` must be an
    /// internal, non-negative scheduler token.
    #[inline]
    pub(super) unsafe fn get_internal<'a>(
        &self,
        work_id: WorkId,
    ) -> Option<Pin<&'a Work>> {
        let entry = self.entry_slot(work_id)?;
        if entry.is_polling() {
            return None;
        }
        let work = entry.work()?;
        // SAFETY: The work remains in its live slot.
        Some(unsafe {
            Pin::new_unchecked(super::utils::erase_lifetime_ref(work))
        })
    }

    #[inline]
    pub(super) fn internal_id(&self, id: WorkId) -> Option<WorkId> {
        let (slot, leased) = decode_external_id(id);
        let entry = self.entries.get(slot.to_usize())?;
        ((entry.flags & ENTRY_LEASED != 0) == leased).then_some(WorkId(slot))
    }

    #[inline]
    pub(super) fn is_internal_id(
        &self,
        external: WorkId,
        internal: WorkId,
    ) -> bool {
        self.internal_id(external) == Some(internal)
    }

    /// Returns the work if it is a leaf.
    #[inline]
    pub(super) fn get_leaf(&self, id: WorkId) -> Option<&Work> {
        let entry = self.entry(id)?;
        if entry.child_last != NIL {
            return None;
        }
        (!entry.is_polling()).then(|| entry.work()).flatten()
    }

    /// Returns the parent work if it exists.
    #[inline]
    pub(super) fn get_parent(&self, id: WorkId) -> Option<&Work> {
        let entry = self.entry(id)?;
        let parent = unwrap_id(entry.parent)?;
        let parent = &self.entries[parent.to_usize()];
        (!parent.is_polling()).then(|| parent.work()).flatten()
    }

    #[inline]
    pub(super) fn parent_internal(&self, id: WorkId) -> Option<WorkId> {
        let entry = self.entry_slot(id)?;
        unwrap_id(entry.parent).map(WorkId)
    }

    /// Returns `true` if the target work is a child of the source work. It
    /// does not check whether it is itself.
    pub(super) fn is_child(&self, source: WorkId, target: WorkId) -> bool {
        let Some(source) = self.internal_id(source) else {
            return false;
        };
        let Some(target) = self.internal_id(target) else {
            return false;
        };
        let mut cursor = target.0;
        loop {
            let entry = match self.entries.get(cursor.to_usize()) {
                Some(entry) => entry,
                None => return false,
            };
            if entry.parent == source.0 {
                return true;
            }
            if entry.parent == NIL {
                return false;
            }
            cursor = entry.parent;
        }
    }

    #[inline]
    pub(super) fn is_in_subtree(&self, source: WorkId, target: WorkId) -> bool {
        self.internal_id(source)
            .zip(self.internal_id(target))
            .is_some_and(|(source, target)| source == target)
            || self.is_child(source, target)
    }

    pub(super) fn is_terminated(&self, id: WorkId) -> bool {
        match self.entry(id) {
            Some(entry) if entry.is_complete() => true,
            Some(entry) if entry.is_closing() || entry.is_polling() => false,
            Some(entry) => entry.work().unwrap().is_terminated(),
            None => true,
        }
    }

    pub(super) fn lease_child(
        &mut self,
        parent: WorkId,
        id: WorkId,
    ) -> Result<WorkLease, WorkLeaseError> {
        if id.is_nil() {
            return Err(WorkLeaseError::Nil);
        }
        let slot = self.internal_id(id).ok_or(WorkLeaseError::Missing)?;
        let parent_slot = self
            .internal_id(parent)
            .ok_or(WorkLeaseError::NotDirectChild)?;
        let entry = self.entry_slot(slot).ok_or(WorkLeaseError::Missing)?;
        if !entry.is_live() || entry.is_polling() {
            return Err(WorkLeaseError::Missing);
        }
        let work = entry.work().unwrap();
        if entry.parent != parent_slot.0 {
            return Err(WorkLeaseError::NotDirectChild);
        }
        let index = slot.0.to_usize();
        if matches!(self.leases.get(index), Some(Some(_))) {
            return Err(WorkLeaseError::AlreadyLeased);
        }
        if entry.flags & ENTRY_EXECUTED != 0
            || entry.child_first != NIL
            || !work.is_spawned()
            || work.is_terminated()
            || matches!(self.wake_tokens.get(index), Some(Some(_)))
        {
            return Err(WorkLeaseError::Ineligible);
        }

        let runtime_generation = self
            .allocate_runtime_generation()
            .ok_or(WorkLeaseError::GenerationExhausted)?;
        let generation = self
            .allocate_work_generation(slot)
            .ok_or(WorkLeaseError::GenerationExhausted)?;
        let state = Rc::new(LeaseGeneration {
            phase: Cell::new(LeasePhase::Active),
        });
        if self.leases.len() <= index {
            self.leases.resize_with(index + 1, || None)
        }
        self.leases[index] = Some(LeaseRecord {
            generation,
            parent: parent_slot,
            state: Rc::clone(&state),
        });
        let rebound = encode_external_id(slot.0, true);
        let entry = self.entry_slot_mut(slot).unwrap();
        entry.flags |= ENTRY_LEASED;
        let work = entry.work_mut().unwrap();
        work.set_work_id(rebound);
        Ok(WorkLease {
            generation,
            id: rebound,
            parent: parent_slot,
            slot,
            runtime_generation,
            state,
        })
    }

    fn validate_lease(
        &self,
        lease: &WorkLease,
    ) -> Result<LeasePhase, WorkLeaseError> {
        let phase = lease.state.phase.get();
        if phase == LeasePhase::Finished {
            return Ok(phase);
        }
        if self.runtime_generation != Some(lease.runtime_generation) {
            return Err(WorkLeaseError::RuntimeMismatch);
        }
        let record = self
            .leases
            .get(lease.slot.0.to_usize())
            .and_then(Option::as_ref)
            .ok_or(WorkLeaseError::StaleGeneration)?;
        if record.generation != lease.generation
            || !Rc::ptr_eq(&record.state, &lease.state)
        {
            return Err(WorkLeaseError::StaleGeneration);
        }
        if record.parent != lease.parent {
            return Err(WorkLeaseError::ParentMismatch);
        }
        let entry = self
            .entry_slot(lease.slot)
            .ok_or(WorkLeaseError::StaleGeneration)?;
        if self.work_generation(lease.slot) != lease.generation {
            return Err(WorkLeaseError::StaleGeneration);
        }
        if entry.parent != lease.parent.0 {
            return Err(WorkLeaseError::ParentMismatch);
        }
        Ok(phase)
    }

    pub(super) fn prepare_lease(
        &mut self,
        lease: &WorkLease,
        cancelled: bool,
    ) -> Result<Option<PreparedLease>, WorkLeaseError> {
        match self.validate_lease(lease)? {
            LeasePhase::Finished => Ok(None),
            LeasePhase::Closing => {
                let ids = self
                    .collect_preorder(lease.slot)
                    .ok_or(WorkLeaseError::StaleGeneration)?;
                let mut closing = self.take_pending_in(&ids);
                if !closing
                    .iter()
                    .any(|(_, closing)| closing.target == lease.slot)
                {
                    self.pending.extend(
                        closing.into_iter().map(|(_, closing)| closing),
                    );
                    return Err(WorkLeaseError::StaleGeneration);
                }
                closing.sort_by(|(left, _), (right, _)| right.cmp(left));
                Ok(Some(PreparedLease {
                    closing: closing
                        .into_iter()
                        .map(|(_, closing)| closing)
                        .collect(),
                    scrub: false,
                }))
            }
            LeasePhase::Complete => {
                let ids = self
                    .collect_preorder(lease.slot)
                    .ok_or(WorkLeaseError::StaleGeneration)?;
                self.prepare_live_subtree(lease.slot, ids).map(Some)
            }
            LeasePhase::Active => {
                if !cancelled {
                    let entry = self
                        .entry_slot(lease.slot)
                        .ok_or(WorkLeaseError::StaleGeneration)?;
                    if !entry.is_live() || entry.is_polling() {
                        return Err(WorkLeaseError::StaleGeneration);
                    }
                    let work = entry.work().unwrap();
                    if !work.is_terminated() {
                        return Err(WorkLeaseError::NotTerminated);
                    }
                }
                let ids = self
                    .collect_preorder(lease.slot)
                    .ok_or(WorkLeaseError::StaleGeneration)?;
                self.prepare_live_subtree(lease.slot, ids).map(Some)
            }
        }
    }

    #[inline]
    pub(super) fn preserve_pending(&mut self, closing: ClosingSubtree) {
        debug_assert!(!closing.is_empty());
        self.pending.push(closing)
    }

    pub(super) fn admit_insert(&self, parent: WorkId) -> Option<WorkInsertion> {
        if self.shutting_down || self.entries.len() == RawWorkId::MAX.to_usize()
        {
            return None;
        }
        let inserting_root = self.entries.is_empty() && parent == WorkId(NIL);
        let (parent_slot, leased_namespace) = if inserting_root {
            (WorkId(NIL), false)
        } else {
            let parent_slot = self.internal_id(parent)?;
            let parent = self.entry_slot(parent_slot).unwrap();
            if !parent.is_live() {
                return None;
            }
            (parent_slot, parent.flags & ENTRY_LEASED != 0)
        };
        Some(WorkInsertion {
            leased_namespace,
            parent: parent_slot,
            root: inserting_root,
        })
    }

    pub(super) fn insert_admitted(
        &mut self,
        insertion: WorkInsertion,
        value: WorkBuilder,
    ) -> InsertedWork {
        debug_assert!(!self.shutting_down);
        debug_assert!(self.entries.len() < RawWorkId::MAX.to_usize());
        let WorkInsertion {
            leased_namespace,
            parent: parent_slot,
            root: inserting_root,
        } = insertion;
        let value = value.build();

        let entry = Entry {
            value: ManuallyDrop::new(value),
            flags: if leased_namespace { ENTRY_LEASED } else { 0 },
            prev: NIL,
            next: NIL,
            parent: parent_slot.0,
            child_first: NIL,
            child_last: NIL,
        };
        // SAFETY: The key is in `RawWorkId::ZERO..=RawWorkId::MAX`.
        let work_id = unsafe {
            RawWorkId::from_usize_unchecked(self.entries.insert(entry))
        };
        let id = WorkId(work_id);
        let entry = &mut self.entries[work_id.to_usize()];
        let external_id = encode_external_id(work_id, leased_namespace);
        entry.work_mut().unwrap().set_work_id(external_id);

        if inserting_root {
            return InsertedWork {
                id: external_id,
                slot: id,
            };
        }
        let parent = &mut self.entries[parent_slot.0.to_usize()];
        if parent.child_last == NIL {
            parent.child_last = work_id;
            parent.child_first = work_id;
        } else {
            let neighbor_id = parent.child_last;
            parent.child_last = work_id;
            self.entries[work_id.to_usize()].prev = neighbor_id;
            self.entries[neighbor_id.to_usize()].next = work_id;
        }
        InsertedWork {
            id: external_id,
            slot: id,
        }
    }

    pub(super) fn insert_plain_init(
        &mut self,
        value: WorkBuilder,
    ) -> Result<InsertedWork, Work> {
        if self.shutting_down || self.entries.len() == RawWorkId::MAX.to_usize()
        {
            return Err(value.build());
        }
        let parent_slot = WorkId(RawWorkId::ONE);
        if self.runtime_generation.is_some() {
            let Some(parent) = self.entry_slot(parent_slot) else {
                return Err(value.build());
            };
            if !parent.is_live() || parent.flags & ENTRY_LEASED != 0 {
                return Err(value.build());
            }
        }
        let entry = Entry {
            value: ManuallyDrop::new(value.build()),
            flags: 0,
            prev: NIL,
            next: NIL,
            parent: parent_slot.0,
            child_first: NIL,
            child_last: NIL,
        };
        // SAFETY: The checked slab key fits `RawWorkId`.
        let work_id = unsafe {
            RawWorkId::from_usize_unchecked(self.entries.insert(entry))
        };
        let id = WorkId(work_id);
        self.entries[work_id.to_usize()].value.set_work_id(id);
        let parent = &mut self.entries[parent_slot.0.to_usize()];
        if parent.child_last == NIL {
            parent.child_last = work_id;
            parent.child_first = work_id;
        } else {
            let neighbor_id = parent.child_last;
            parent.child_last = work_id;
            self.entries[work_id.to_usize()].prev = neighbor_id;
            self.entries[neighbor_id.to_usize()].next = work_id;
        }
        Ok(InsertedWork { id, slot: id })
    }

    /// Returns the work if there are no more slots or the parent is closing.
    pub(super) fn insert(
        &mut self,
        parent: WorkId,
        value: WorkBuilder,
    ) -> Result<InsertedWork, Work> {
        let Some(insertion) = self.admit_insert(parent) else {
            return Err(value.build());
        };
        Ok(self.insert_admitted(insertion, value))
    }

    #[inline]
    pub(super) fn len(&self) -> RawWorkId {
        // SAFETY: The length cannot exceed `RawWorkId::MAX`.
        unsafe { RawWorkId::from_usize_unchecked(self.entries.len()) }
    }

    pub(super) fn begin_call(&mut self, id: WorkId) -> Option<WorkCall> {
        let entry = self.entry_slot_mut(id)?;
        if !entry.is_live() {
            return None;
        }
        entry.flags |= ENTRY_EXECUTED;
        Some(entry.work().unwrap().call())
    }

    pub(super) fn begin_poll(&mut self, id: WorkId) -> Option<WorkCall> {
        let entry = self.entry_slot_mut(id)?;
        if !entry.is_live() {
            return None;
        }
        entry.flags |= ENTRY_EXECUTED;
        Some(entry.work().unwrap().prepare_poll())
    }

    #[inline]
    pub(super) fn begin_plain_poll(&mut self, id: WorkId) -> Option<WorkCall> {
        debug_assert!(self.is_plain());
        let entry = self.entry_slot_mut(id)?;
        debug_assert!(entry.is_live());
        entry.flags |= ENTRY_EXECUTED;
        Some(entry.value.prepare_poll())
    }

    pub(super) fn begin_leaf_call(&mut self, id: WorkId) -> Option<WorkCall> {
        if self.entry_slot(id)?.child_last != NIL {
            return None;
        }
        self.begin_call(id)
    }

    #[inline]
    pub(super) fn is_plain(&self) -> bool {
        self.runtime_generation.is_none()
    }

    #[inline]
    pub(super) fn begin_plain_leaf_call(
        &mut self,
        id: WorkId,
    ) -> Option<(WorkCall, Option<WorkId>)> {
        debug_assert!(self.is_plain());
        let entry = self.entry_slot_mut(id)?;
        if entry.child_last != NIL || !entry.is_live() {
            return None;
        }
        let parent = unwrap_id(entry.parent).map(WorkId);
        entry.flags |= ENTRY_EXECUTED;
        Some((entry.value.call(), parent))
    }

    pub(super) fn prepare_cancel(
        &mut self,
        id: WorkId,
    ) -> Result<PreparedLease, WorkLeaseError> {
        let ids = self.collect_preorder(id).ok_or(WorkLeaseError::Missing)?;
        self.prepare_live_subtree(id, ids)
    }

    pub(super) fn prepare_shutdown_leases(&mut self) -> PreparedLease {
        let mut roots = Vec::new();
        for index in 0..self.leases.len() {
            // SAFETY: Lease indices originate from valid slab keys.
            let id = WorkId(unsafe { RawWorkId::from_usize_unchecked(index) });
            if self.has_lease(id) && !self.has_leased_ancestor(id) {
                roots.push(id)
            }
        }

        let mut closing = Vec::new();
        let mut scrub = false;
        for target in roots {
            let phase = self.leases[target.0.to_usize()]
                .as_ref()
                .unwrap()
                .state
                .phase
                .get();
            let ids = self
                .collect_preorder(target)
                .expect("missing leased shutdown subtree");
            match phase {
                LeasePhase::Active | LeasePhase::Complete => {
                    let prepared = self
                        .prepare_live_subtree(target, ids)
                        .expect("failed to seal leased shutdown subtree");
                    scrub |= prepared.scrub;
                    closing.extend(prepared.closing)
                }
                LeasePhase::Closing => {
                    let mut nested = self.take_pending_in(&ids);
                    assert!(
                        nested
                            .iter()
                            .any(|(_, closing)| closing.target == target),
                        "missing pending leased shutdown subtree",
                    );
                    nested.sort_by(|(left, _), (right, _)| right.cmp(left));
                    closing
                        .extend(nested.into_iter().map(|(_, closing)| closing))
                }
                LeasePhase::Finished => {}
            }
        }
        PreparedLease { closing, scrub }
    }

    pub(super) fn cancel_call(&mut self, id: WorkId) {
        let entry = self.entry_slot_mut(id).expect("missing polled work");
        assert!(entry.is_live(), "non-live polled work");
    }

    pub(super) fn finish_poll(
        &mut self,
        id: WorkId,
        state: WorkState,
    ) -> WorkPollAction {
        let entry = self.entry_slot_mut(id).expect("missing polled work");
        assert!(entry.is_live(), "non-live polled work");
        let work = entry.work_mut().unwrap();
        match state {
            WorkState::Yield if work.is_spawned() => {
                work.wake();
                WorkPollAction::Queue
            }
            WorkState::Ready if work.is_spawned() => {
                // SAFETY: This short borrow ends before user code can run.
                unsafe { Pin::new_unchecked(work).as_ref().abort() }
                WorkPollAction::Garbage
            }
            WorkState::Pending | WorkState::Yield | WorkState::Ready => {
                WorkPollAction::None
            }
        }
    }

    #[inline]
    pub(super) fn finish_plain_poll(
        &mut self,
        id: WorkId,
        state: WorkState,
    ) -> WorkPollAction {
        let entry = self.entry_slot_mut(id).expect("missing polled work");
        debug_assert!(entry.is_live());
        let work = &mut *entry.value;
        match state {
            WorkState::Yield if work.is_spawned() => {
                work.wake();
                WorkPollAction::Queue
            }
            WorkState::Ready if work.is_spawned() => {
                // SAFETY: This short borrow ends before user code can run.
                unsafe { Pin::new_unchecked(work).as_ref().abort() }
                WorkPollAction::Garbage
            }
            WorkState::Pending | WorkState::Yield | WorkState::Ready => {
                WorkPollAction::None
            }
        }
    }

    pub(super) fn seal_polled_leaf(
        &mut self,
        id: WorkId,
    ) -> Option<DetachedWork> {
        let entry = self.entry_slot_mut(id).expect("missing polled work");
        if entry.child_last != NIL {
            assert!(entry.is_live(), "non-live polled work");
            return None;
        }
        if !entry.is_live() {
            return None;
        }
        entry.flags = (entry.flags | ENTRY_CLOSING) & !ENTRY_POLLING;
        // SAFETY: This verified live entry owns its work exactly once.
        let work = unsafe { ManuallyDrop::take(&mut entry.value) };
        self.mark_closing(id);
        Some(DetachedWork {
            id,
            work,
            terminated: true,
        })
    }

    #[inline]
    pub(super) fn seal_plain_polled_leaf(
        &mut self,
        id: WorkId,
    ) -> Option<DetachedWork> {
        debug_assert!(self.is_plain());
        let entry = self.entry_slot_mut(id)?;
        if entry.child_last != NIL {
            debug_assert!(entry.is_live());
            return None;
        }
        if !entry.is_live() {
            return None;
        }
        entry.flags |= ENTRY_CLOSING;
        // SAFETY: This verified live plain entry owns its work exactly once.
        let work = unsafe { ManuallyDrop::take(&mut entry.value) };
        Some(DetachedWork {
            id,
            work,
            terminated: true,
        })
    }

    #[inline]
    pub(super) fn finish_plain_closing_leaf(&mut self, id: WorkId) {
        debug_assert!(self.is_plain());
        debug_assert!(self.remove_stack.is_empty());
        debug_assert!(self.entry_slot(id).is_some());
        let work_id = id.0;
        let entry = self.entries.remove(work_id.to_usize());
        debug_assert!(entry.is_closing());
        debug_assert_eq!(entry.child_first, NIL);
        self.unlink_removed_entry(
            work_id,
            entry.parent,
            entry.prev,
            entry.next,
        );
        ::core::mem::forget(entry);
    }

    pub(super) fn finish_closing_leaf(&mut self, id: WorkId) -> Option<WorkId> {
        let entry = self.entry_slot(id)?;
        debug_assert!(entry.is_closing());
        debug_assert_eq!(entry.child_first, NIL);
        if self.runtime_generation.is_none() {
            let parent = unwrap_id(entry.parent).map(WorkId);
            let entry = self.remove_leaf_inner(id);
            debug_assert!(entry.is_closing());
            return parent;
        }
        let generation = self.work_generation(id);
        let parent = unwrap_id(entry.parent).map(WorkId);
        let owner = if entry.flags & ENTRY_LEASED != 0 {
            self.lease_owner(id)
        } else {
            None
        };
        let entry = self.remove_leaf_inner(id);
        debug_assert!(entry.is_closing());
        self.finish_identity(id);
        if owner
            == Some(LeaseOwner {
                generation,
                slot: id,
            })
        {
            self.finish_owner_tombstones(owner.unwrap())
        }
        parent
    }

    fn detach_complete_leaf(&mut self, id: WorkId) -> LeaseOwner {
        let entry = self.entry_slot(id).expect("missing complete work");
        assert!(entry.is_complete(), "non-complete work");
        let owner = self.complete_owners[id.0.to_usize()]
            .expect("missing complete owner");
        debug_assert_eq!(entry.child_first, NIL);
        debug_assert_ne!(entry.parent, NIL);
        let work_id = id.0;
        let parent_id = entry.parent;
        let entry_prev = entry.prev;
        let entry_next = entry.next;
        let prev = unwrap_id(entry_prev);
        let next = unwrap_id(entry_next);
        let parent = &mut self.entries[parent_id.to_usize()];
        match (prev, next) {
            (Some(_), Some(_)) => {}
            (Some(neighbor_id), None) => parent.child_last = neighbor_id,
            (None, Some(neighbor_id)) => parent.child_first = neighbor_id,
            (None, None) => {
                parent.child_last = NIL;
                parent.child_first = NIL;
            }
        }
        if let Some(neighbor_id) = prev {
            self.entries[neighbor_id.to_usize()].next = entry_next
        }
        if let Some(neighbor_id) = next {
            self.entries[neighbor_id.to_usize()].prev = entry_prev
        }
        let entry = &mut self.entries[work_id.to_usize()];
        entry.parent = NIL;
        entry.prev = NIL;
        entry.next = NIL;
        self.mark_identity_finished(id);
        owner
    }

    fn finish_owner_tombstones(&mut self, owner: LeaseOwner) {
        debug_assert!(self.remove_stack.is_empty());
        for (index, entry) in self.entries.iter() {
            if entry.is_complete()
                && self.complete_owners.get(index) == Some(&Some(owner))
            {
                // SAFETY: Slab keys fit the configured `RawWorkId` range.
                self.remove_stack
                    .push(unsafe { RawWorkId::from_usize_unchecked(index) })
            }
        }
        while let Some(id) = self.remove_stack.pop() {
            let entry = self.entries.remove(id.to_usize());
            debug_assert!(entry.is_complete());
            debug_assert_eq!(entry.parent, NIL);
            debug_assert_eq!(entry.prev, NIL);
            debug_assert_eq!(entry.next, NIL);
            self.finish_identity(WorkId(id))
        }
    }

    pub(super) fn finish_dropped_leaf(
        &mut self,
        id: WorkId,
        quarantine: bool,
    ) -> Option<WorkId> {
        let entry = self.entry_slot(id)?;
        debug_assert!(entry.is_closing());
        debug_assert_eq!(entry.child_first, NIL);
        let quarantine = quarantine
            && entry.flags & ENTRY_LEASED != 0
            && !self.shutting_down;
        if !quarantine {
            return self.finish_closing_leaf(id);
        }
        let Some(owner) = self.lease_owner(id) else {
            return self.finish_closing_leaf(id);
        };
        let parent = unwrap_id(entry.parent).map(WorkId);
        let index = id.0.to_usize();
        if self.complete_owners.len() <= index {
            self.complete_owners.resize(index + 1, None)
        }
        self.complete_owners[index] = Some(owner);
        let entry = self.entry_slot_mut(id).unwrap();
        entry.flags = (entry.flags | ENTRY_COMPLETE) & !ENTRY_CLOSING;
        self.mark_complete(id);
        parent
    }

    #[inline]
    pub(super) fn has_complete_descendant(&self, source: WorkId) -> bool {
        if self.leases.is_empty() {
            return false;
        }
        self.entries.iter().any(|(_, entry)| {
            if !entry.is_complete() {
                return false;
            }
            let mut parent = entry.parent;
            while let Some(parent_id) = unwrap_id(parent) {
                if parent_id == source.0 {
                    return true;
                }
                let Some(entry) = self.entries.get(parent_id.to_usize()) else {
                    return false;
                };
                parent = entry.parent
            }
            false
        })
    }

    #[inline]
    pub(super) fn begin_shutdown(&mut self) {
        self.shutting_down = true
    }

    pub(super) fn take_shutdown_leaf(&mut self) -> Option<DetachedWork> {
        let mut id = WorkId(NIL);
        loop {
            let entry = self.entry_slot(id)?;
            let Some(child) = unwrap_id(entry.child_last) else {
                break;
            };
            id = WorkId(child)
        }

        let entry = self.entry_slot_mut(id).unwrap();
        if !entry.is_live() || entry.is_polling() {
            panic!("non-live ordinary shutdown leaf")
        }
        let work = entry.take_work().unwrap();
        self.mark_closing(id);
        Some(DetachedWork {
            id,
            work,
            terminated: false,
        })
    }

    fn remove_leaf_inner(&mut self, work_id: WorkId) -> Entry {
        debug_assert!(self.remove_stack.is_empty());
        let work_id = work_id.0;
        let entry = self.entries.remove(work_id.to_usize());
        self.unlink_removed_entry(
            work_id,
            entry.parent,
            entry.prev,
            entry.next,
        );
        entry
    }

    #[inline]
    fn unlink_removed_entry(
        &mut self,
        work_id: RawWorkId,
        parent_id: RawWorkId,
        entry_prev: RawWorkId,
        entry_next: RawWorkId,
    ) {
        if work_id == NIL {
            return;
        }

        let prev = unwrap_id(entry_prev);
        let next = unwrap_id(entry_next);
        let parent = &mut self.entries[parent_id.to_usize()];
        match (prev, next) {
            (Some(_), Some(_)) => {}
            (Some(neighbor_id), None) => parent.child_last = neighbor_id,
            (None, Some(neighbor_id)) => parent.child_first = neighbor_id,
            (None, None) => {
                parent.child_last = NIL;
                parent.child_first = NIL;
            }
        }
        if let Some(neighbor_id) = prev {
            self.entries[neighbor_id.to_usize()].next = entry_next
        }
        if let Some(neighbor_id) = next {
            self.entries[neighbor_id.to_usize()].prev = entry_prev
        }
    }

    pub(super) fn close_wake_inbox(&mut self) -> Vec<WakeTokenRef> {
        self.wake_inbox
            .as_ref()
            .map(WakeInboxOwner::close)
            .unwrap_or_default()
    }

    pub(super) fn drain_wake_inbox(&self) -> Vec<WakeTokenRef> {
        self.wake_inbox
            .as_ref()
            .map(WakeInboxOwner::drain)
            .unwrap_or_default()
    }

    #[inline]
    pub(super) fn has_wake_inbox(&self) -> bool {
        self.wake_inbox.is_some()
    }

    pub(super) fn handles_wake_token(&self, token: &WakeTokenRef) -> bool {
        if self.runtime_generation != Some(token.runtime_generation()) {
            return false;
        }
        let Some(entry) = self.entry(token.id()) else {
            return false;
        };
        self.work_generation(WorkId(decode_external_id(token.id()).0))
            == token.work_generation()
            && !entry.is_closing()
            && !entry.is_complete()
    }

    pub(super) fn is_runtime_generation(&self, generation: u64) -> bool {
        self.runtime_generation == Some(generation)
    }

    pub(super) fn wake_token(&mut self, id: WorkId) -> Option<WakeTokenRef> {
        let slot = self.internal_id(id)?;
        let runtime_generation = self.allocate_runtime_generation()?;
        let generation = self.allocate_work_generation(slot)?;
        if self.wake_inbox.is_none() {
            self.wake_inbox = Some(WakeInboxOwner::new(runtime_generation))
        }
        let index = slot.0.to_usize();
        if self.wake_tokens.len() <= index {
            self.wake_tokens.resize_with(index + 1, || None)
        }
        if let Some(token) = &self.wake_tokens[index]
            && token.work_generation() == generation
        {
            return Some(token.clone());
        }
        let token = self.wake_inbox.as_ref().unwrap().token(id, generation);
        self.wake_tokens[index] = Some(token.clone());
        Some(token)
    }

    #[cfg(test)]
    pub(super) fn auxiliary_capacity(&self) -> usize {
        self.complete_owners.capacity()
            + self.generations.capacity()
            + self.leases.capacity()
            + self.pending.capacity()
            + self.remove_stack.capacity()
            + self.wake_tokens.capacity()
            + usize::from(self.wake_inbox.is_some())
    }
}
