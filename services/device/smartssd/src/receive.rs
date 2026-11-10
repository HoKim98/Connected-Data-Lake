use alloc::{collections::BTreeMap, rc::Rc};
use core::slice;

use wasm_direct_core::subring::{
    Arena, DeviceBuffer, Entry, RingError, SubRing,
};

#[derive(Copy, Clone, Debug)]
pub struct Area {
    pub arena: u64,
    pub capacity: usize,
    pub mapping_bytes: usize,
    pub index: u64,
    pub allocation_bytes: u64,
    pub offset: usize,
    pub bytes: usize,
}

struct Shared {
    buffer: DeviceBuffer,
    area: Area,
    ring: SubRing,
}

pub struct Client(Rc<Shared>);

pub struct Relay {
    source: Rc<Shared>,
    ring: SubRing,
    pending: BTreeMap<u64, (Entry, Fragment)>,
    next: u64,
    socket: Option<u64>,
    finished: bool,
}

pub enum Arrival {
    Data(Fragment),
    Closed { socket: u64, status: i32 },
}

/// One kernel receive reference, retained through every consumer access.
/// Dropping the fragment returns its ticket through the shared SQ.
pub struct Fragment {
    held: Rc<Held>,
    start: usize,
    length: usize,
}

struct Held {
    shared: Rc<Shared>,
    entry: Entry,
}

impl Client {
    pub fn relay(&self, ring: SubRing) -> Result<Relay, RingError> {
        if ring.arena() == self.0.ring.arena() && ring.id() == self.0.ring.id()
        {
            return Err(RingError::Format);
        }
        Ok(Relay {
            source: self.0.clone(),
            ring,
            pending: BTreeMap::new(),
            next: 1,
            socket: None,
            finished: false,
        })
    }

    /// # Safety
    /// `area` transfers one live allocation reference. Its private arena
    /// stays dedicated to this receive pool. The producer owns kernel
    /// registration; peers exclusively consume CQ entries and return
    /// each ticket once. The producer limits published live tickets to
    /// the ring capacity. Mappings and ePipe metadata stay coherent and
    /// intact through the final consumer.
    pub unsafe fn attach(
        arena: &Arena,
        area: Area,
        ring: SubRing,
    ) -> Result<Self, RingError> {
        if arena.id() != area.arena
            || area.bytes == 0
            || area.offset.checked_add(area.bytes).is_none_or(|end| {
                end as u128 > u128::from(area.allocation_bytes)
            })
        {
            return Err(RingError::Geometry);
        }
        let buffer =
            unsafe { arena.attach_device(area.index, area.allocation_bytes)? };
        Ok(Self(Rc::new(Shared { buffer, area, ring })))
    }

    pub fn receive(&self) -> Result<Option<Arrival>, RingError> {
        let Some(entry) = self.0.ring.take_completion() else {
            return Ok(None);
        };
        if entry.arguments[2] != self.0.area.arena || entry.arguments[3] != 0 {
            return Err(RingError::Format);
        }
        if entry.arguments[1] == 0 {
            if entry.request != 0 || entry.arguments[0] != 0 {
                return Err(RingError::Format);
            }
            return Ok(Some(Arrival::Closed {
                socket: entry.device,
                status: entry.command as i64 as i32,
            }));
        }
        if entry.request == 0
            || entry.command != 0
            || entry.arguments[0]
                .checked_add(entry.arguments[1])
                .is_none_or(|end| end as u128 > self.0.area.bytes as u128)
        {
            return Err(RingError::Geometry);
        }
        Ok(Some(Arrival::Data(Fragment {
            held: Rc::new(Held {
                shared: self.0.clone(),
                entry,
            }),
            start: 0,
            length: entry.arguments[1] as usize,
        })))
    }
}

impl Relay {
    pub fn forward(
        &mut self,
        fragment: Fragment,
    ) -> Result<(), (RingError, Fragment)> {
        if self.finished
            || !Rc::ptr_eq(&self.source, &fragment.held.shared)
            || self
                .socket
                .is_some_and(|socket| socket != fragment.socket())
        {
            return Err((RingError::Format, fragment));
        }
        let Some(next) = self.next.checked_add(1) else {
            return Err((RingError::Exhausted, fragment));
        };
        if self.pending.len() >= self.ring.capacity() {
            return Err((RingError::Exhausted, fragment));
        }
        let entry = Entry {
            request: self.next,
            device: fragment.socket(),
            command: 0,
            arguments: [
                fragment.offset(),
                fragment.bytes().len() as u64,
                self.source.area.arena,
                0,
            ],
        };
        if self.ring.complete(entry).is_err() {
            return Err((RingError::Exhausted, fragment));
        }
        self.socket = Some(entry.device);
        self.pending.insert(entry.request, (entry, fragment));
        self.next = next;
        Ok(())
    }

    pub fn progress(&mut self) -> Result<usize, RingError> {
        let mut released = 0;
        while let Some(entry) = self.ring.take_submission() {
            if self.pending.get(&entry.request).map(|(sent, _)| sent)
                != Some(&entry)
            {
                return Err(RingError::Format);
            }
            self.pending.remove(&entry.request);
            released += 1;
        }
        Ok(released)
    }

    pub fn idle(&self) -> bool {
        self.pending.is_empty()
    }

    pub fn finish(
        &mut self,
        socket: u64,
        status: i32,
    ) -> Result<(), RingError> {
        if self.finished || self.socket.is_some_and(|value| value != socket) {
            return Err(RingError::Format);
        }
        if !self.idle() {
            return Err(RingError::Exhausted);
        }
        self.ring
            .complete(Entry {
                request: 0,
                device: socket,
                command: status as i64 as u64,
                arguments: [0, 0, self.source.area.arena, 0],
            })
            .map_err(|_| RingError::Exhausted)?;
        self.finished = true;
        Ok(())
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        if !self.pending.is_empty() {
            // Downstream readers retain the original receive tickets until
            // their CQEs arrive. An abandoned relay keeps these pages pinned.
            core::mem::forget(core::mem::take(&mut self.pending));
        }
    }
}

impl Fragment {
    pub fn ticket(&self) -> u64 {
        self.held.entry.request
    }

    pub fn socket(&self) -> u64 {
        self.held.entry.device
    }

    pub fn offset(&self) -> u64 {
        self.held.entry.arguments[0] + self.start as u64
    }

    pub fn bytes(&self) -> &[u8] {
        // SAFETY: Bounds were checked on admission. This live CQ ticket
        // keeps the kernel reference until Drop publishes the
        // matching SQ entry.
        unsafe {
            slice::from_raw_parts(
                self.held.shared.buffer.pointer().add(
                    self.held.shared.area.offset
                        + self.held.entry.arguments[0] as usize
                        + self.start,
                ),
                self.length,
            )
        }
    }

    /// Both read-only portions retain the original kernel receive reference.
    /// Its ticket returns once, after the last portion finishes downstream I/O.
    pub fn split_at(mut self, offset: usize) -> Result<(Self, Self), Self> {
        if offset == 0 || offset >= self.length {
            return Err(self);
        }
        let right = Self {
            held: self.held.clone(),
            start: self.start + offset,
            length: self.length - offset,
        };
        self.length = offset;
        Ok((self, right))
    }

    pub(crate) fn belongs_to(&self, arena: &Arena, area: Area) -> bool {
        self.held.shared.area.arena == area.arena
            && self.held.shared.area.index == area.index
            && self.held.shared.area.offset == area.offset
            && self.held.shared.area.bytes == area.bytes
            && self.held.shared.buffer.belongs_to(arena)
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        // At most capacity tickets are published. Each fragment returns
        // once, so outstanding fragments plus unconsumed returns
        // fit in the SQ. A broken peer protocol retains the kernel
        // reference until teardown.
        if self.shared.ring.submit(self.entry).is_err() {
            ::wasm_direct_core::tracing::warn!(
                "failed to submit a receive entry"
            );
        }
    }
}
