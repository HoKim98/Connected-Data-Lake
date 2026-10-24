//! Owned ePipe command frames passed from a shared SQ/CQ to Linux I/O.
//!
//! The peers exchange one allocation reference in each direction. Native
//! io_uring requests address the payload inside that reservation. Only SQE
//! metadata is translated; network copy usage arrives in release notifications.

use alloc::{
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};
use core::{mem, slice};
use std::{
    fs::File,
    io,
    os::fd::{AsRawFd, OwnedFd},
};
use wasm_direct_core::primitive::{
    SignedPrimitive, SplitPrimitive, U64Primitive, UnsignedPrimitive,
};
pub use wasm_direct_core::subring::{
    Arena, Lease, LeaseTransfer, RingError, SubRing, Transfer,
};
use wasm_direct_core::subring::{DeviceBuffer, Entry};

pub mod pages;

use crate::consts::subring::{CANCEL, HEADER, REPORT_USAGE, USAGE_COPIED};

type IoRing =
    io_uring::IoUring<io_uring::squeue::Entry128, io_uring::cqueue::Entry32>;

/// One exclusively owned command and payload allocation.
pub struct Frame {
    buffer: DeviceBuffer,
    arena: u64,
}

impl Frame {
    pub fn new(
        arena: &Arena,
        command: &[u32; 16],
        length: usize,
    ) -> Result<Self, RingError> {
        let length = HEADER.checked_add(length).ok_or(RingError::Geometry)?;
        let buffer = arena.allocate()?.zeroed_device(length)?;
        let mut frame = Self {
            buffer,
            arena: arena.id(),
        };
        frame.retarget(command);
        Ok(frame)
    }

    pub fn index(&self) -> u64 {
        self.buffer.index()
    }

    pub fn payload(&self) -> &[u8] {
        // SAFETY: A frame exists only while its allocation is exclusively
        // owned by this endpoint, before submission or after completion.
        unsafe {
            slice::from_raw_parts(
                self.buffer.pointer().add(HEADER),
                self.buffer.len() - HEADER,
            )
        }
    }

    pub fn payload_mut(&mut self) -> &mut [u8] {
        // SAFETY: The exclusive frame owner also owns every payload byte.
        unsafe {
            slice::from_raw_parts_mut(
                self.buffer.pointer().add(HEADER),
                self.buffer.len() - HEADER,
            )
        }
    }

    pub fn command(&self) -> [u32; 16] {
        let bytes =
            unsafe { slice::from_raw_parts(self.buffer.pointer(), HEADER) };
        core::array::from_fn(|i| {
            u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap())
        })
    }

    fn retarget(&mut self, command: &[u32; 16]) {
        // SAFETY: The exclusive owner holds a new or fully completed buffer.
        // This update touches only its command header, preserving payload
        // bytes.
        let bytes =
            unsafe { slice::from_raw_parts_mut(self.buffer.pointer(), HEADER) };
        for (word, bytes) in command.iter().zip(bytes.as_chunks_mut::<4>().0) {
            bytes.copy_from_slice(&word.to_le_bytes());
        }
    }
}

pub struct Reply {
    pub request: u64,
    pub status: i32,
    pub result: u64,
    pub frame: Frame,
}

pub struct Client {
    arena: Arena,
    ring: SubRing,
}

impl Client {
    /// # Safety
    /// Both peers retain mappings of the same arena and use this exclusive
    /// frame protocol. Each published allocation reference is consumed once.
    /// Peers preserve the immutable queue header and ePipe allocator metadata.
    pub unsafe fn new(arena: Arena, ring: SubRing) -> Result<Self, RingError> {
        if arena.id() != ring.arena() {
            return Err(RingError::Format);
        }
        Ok(Self { arena, ring })
    }

    pub fn submit(&self, frame: Frame, request: u64) -> Result<(), Frame> {
        if frame.arena != self.arena.id()
            || !frame.buffer.belongs_to(&self.arena)
        {
            return Err(frame);
        }
        let command = frame.command();
        let (index, length) = frame.buffer.into_transfer();
        let entry = Entry {
            request,
            device: u64::from(command[1]),
            command: u64::from(command[0] & 0xff),
            arguments: [index, length, 0, self.arena.id()],
        };
        if self.ring.submit(entry).is_ok() {
            return Ok(());
        }
        // SAFETY: Publication failed; this endpoint still owns the reference.
        let buffer =
            unsafe { self.arena.attach_device(index, length) }.unwrap();
        Err(Frame {
            buffer,
            arena: self.arena.id(),
        })
    }

    pub fn completion(&self) -> Result<Option<Reply>, RingError> {
        let Some(entry) = self.ring.take_completion() else {
            return Ok(None);
        };
        let frame = unsafe { receive(&self.arena, entry)? };
        Ok(Some(Reply {
            request: entry.request,
            status: entry.command.low_half().to_signed(),
            result: entry.arguments[2],
            frame,
        }))
    }

    /// Forward a successful completion to this endpoint in the same arena.
    /// Only the command header changes; the allocation, extent and payload stay
    /// in place. Failure returns the complete original reply, including its
    /// command, so callers retain ownership while awaiting SQ capacity.
    pub fn forward(
        &self,
        mut reply: Reply,
        command: &[u32; 16],
        request: u64,
    ) -> Result<(), Reply> {
        if reply.status != 0 {
            return Err(reply);
        }
        let original = reply.frame.command();
        reply.frame.retarget(command);
        let Reply {
            request: prior,
            status,
            result,
            frame,
        } = reply;
        match self.submit(frame, request) {
            Ok(()) => Ok(()),
            Err(mut frame) => {
                frame.retarget(&original);
                Err(Reply {
                    request: prior,
                    status,
                    result,
                    frame,
                })
            }
        }
    }
}

unsafe fn receive(arena: &Arena, entry: Entry) -> Result<Frame, RingError> {
    if entry.arguments[3] != arena.id() || entry.arguments[1] < HEADER.to_u64()
    {
        return Err(RingError::Format);
    }
    // SAFETY: The endpoint constructor establishes one exclusive reference
    // transferred by this entry. Bounds remain checked by the arena.
    let buffer =
        unsafe { arena.attach_device(entry.arguments[0], entry.arguments[1])? };
    Ok(Frame {
        buffer,
        arena: arena.id(),
    })
}

struct Pending {
    entry: Entry,
    frame: Frame,
    completion: Completion,
    cancel_requested: bool,
}

#[derive(Copy, Clone)]
enum Completion {
    Nvme,
    Receive,
    Send {
        result: Option<i32>,
        more: bool,
        notified: bool,
    },
}

struct Ready {
    pending: Pending,
    status: i32,
    result: u64,
}

#[derive(Copy, Clone, Debug, Default)]
pub struct Activity {
    pub submitted: u64,
    pub completed: u64,
    pub published: u64,
    pub peak: usize,
    pub payload_bytes: u64,
    pub send_results: u64,
    pub send_notifications: u64,
    pub send_retained: u64,
    pub send_copied: u64,
    pub send_direct: u64,
    pub cancellations: u64,
    pub cancelled: u64,
}

/// Ownership released after a producer and completion consumer have detached.
#[derive(Copy, Clone, Debug, Default)]
pub struct Retirement {
    pub activity: Activity,
    pub unsubmitted: usize,
    pub completed: usize,
    pub failed: usize,
}

/// Native descriptors bound by the operator. Socket commands use word 0 for
/// send (1) or receive (2), word 1 for the target, and zero remaining words.
/// Socket replies carry the transferred byte count in `Reply::result`.
pub enum Target {
    Nvme(File),
    Socket(OwnedFd),
}

/// Operator-bound native targets sharing one SQ/CQ and allocation protocol.
/// A send owns its frame through the kernel's final release notification.
pub struct Driver {
    io: IoRing,
    arena: Arena,
    ring: SubRing,
    devices: BTreeMap<u32, Target>,
    pending: BTreeMap<u64, Pending>,
    ready: VecDeque<Ready>,
    sequence: u64,
    activity: Activity,
    cancelling: usize,
}

impl Driver {
    /// # Safety
    /// Peers follow `Client::new`'s arena and exclusive reference requirements.
    /// Each descriptor names the supplied namespace and stays privately owned
    /// by this driver through the last io_uring completion.
    pub unsafe fn new(
        arena: Arena,
        ring: SubRing,
        devices: Vec<(u32, File)>,
    ) -> io::Result<Self> {
        unsafe {
            Self::with_targets(
                arena,
                ring,
                devices
                    .into_iter()
                    .map(|(id, file)| (id, Target::Nvme(file)))
                    .collect(),
            )
        }
    }

    /// # Safety
    /// Peers follow `Client::new`'s arena and exclusive reference requirements.
    /// Each NVMe identifier matches its namespace. Connected sockets and
    /// namespace descriptors stay privately owned through native completion.
    pub unsafe fn with_targets(
        arena: Arena,
        ring: SubRing,
        devices: Vec<(u32, Target)>,
    ) -> io::Result<Self> {
        if arena.id() != ring.arena() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let count = u32::try_from(ring.capacity())
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        let cq = count.checked_mul(4).ok_or(io::ErrorKind::InvalidInput)?;
        let io = IoRing::builder().setup_cqsize(cq).build(count)?;
        let mut targets = BTreeMap::new();
        for (id, target) in devices {
            if targets.insert(id, target).is_some() {
                return Err(io::ErrorKind::InvalidInput.into());
            }
        }
        Ok(Self {
            io,
            arena,
            ring,
            devices: targets,
            pending: BTreeMap::new(),
            ready: VecDeque::new(),
            sequence: 0,
            activity: Activity::default(),
            cancelling: 0,
        })
    }

    pub fn activity(&self) -> Activity {
        self.activity
    }

    pub fn idle(&self) -> bool {
        self.pending.is_empty() && self.ready.is_empty()
    }

    fn join_native(&mut self) -> io::Result<()> {
        while !self.pending.is_empty() || self.cancelling != 0 {
            let mut deferred = false;
            // Network receives wait for remote input indefinitely. Cancel
            // each owned network request, then join its own completion and any
            // outstanding send release notification before recycling a frame.
            for (id, pending) in &mut self.pending {
                if pending.cancel_requested
                    || matches!(pending.completion, Completion::Nvme)
                {
                    continue;
                }
                let command = io_uring::squeue::Entry128::from(
                    io_uring::opcode::AsyncCancel::new(*id).build(),
                )
                .user_data(*id | CANCEL);
                // SAFETY: Cancellation refers only to this driver's request.
                if unsafe { self.io.submission().push(&command) }.is_err() {
                    deferred = true;
                    break;
                }
                pending.cancel_requested = true;
                self.cancelling += 1;
                self.activity.cancellations += 1;
            }
            // Flush a full SQ before waiting so a deferred cancellation
            // reaches a receive whose remote peer holds the connection open.
            match self.io.submit_and_wait(usize::from(!deferred)) {
                Ok(_) => self.collect(),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    continue;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Retire this endpoint while keeping every native payload owner until CQE.
    /// Queued requests stay unsubmitted; completed and queued references return
    /// to the allocator. A dedicated arena owner then reclaims references
    /// stranded in the terminated producer's local variables.
    ///
    /// # Safety
    /// The supervisor has joined every producer and CQ consumer. Their final
    /// published entries preserve the exclusive frame protocol and allocator
    /// metadata. This driver exclusively consumes both queues during
    /// retirement.
    pub unsafe fn retire(mut self) -> io::Result<Retirement> {
        self.join_native()?;
        let mut retired = Retirement {
            activity: self.activity,
            ..Retirement::default()
        };
        for ready in self.ready.drain(..) {
            retired.completed += 1;
            retired.failed += usize::from(ready.status != 0);
            drop(ready);
        }
        while let Some(entry) = self.ring.take_completion() {
            let frame = unsafe { receive(&self.arena, entry) }
                .map_err(|_| io::ErrorKind::InvalidData)?;
            retired.completed += 1;
            retired.failed += usize::from(entry.command.low_half() != 0);
            drop(frame);
        }
        while let Some(entry) = self.ring.take_submission() {
            let frame = unsafe { receive(&self.arena, entry) }
                .map_err(|_| io::ErrorKind::InvalidData)?;
            retired.unsubmitted += 1;
            drop(frame);
        }
        Ok(retired)
    }

    fn command(
        &self,
        frame: &Frame,
        entry: Entry,
    ) -> Result<(io_uring::squeue::Entry128, Completion), i32> {
        let words = frame.command();
        if words[0] & 0xffff_ff00 != 0
            || words[4..10].iter().any(|word| *word != 0)
            || entry.device != u64::from(words[1])
            || entry.command != u64::from(words[0])
        {
            return Err(-22);
        }
        let target = self.devices.get(&words[1]).ok_or(-19)?;
        let length =
            u32::try_from(frame.buffer.len() - HEADER).map_err(|_| -22)?;
        let file = match target {
            Target::Nvme(file) => file,
            Target::Socket(socket) => {
                if length > i32::MAX.unsigned_abs()
                    || words[2..].iter().any(|word| *word != 0)
                {
                    return Err(-22);
                }
                let address = unsafe { frame.buffer.pointer().add(HEADER) };
                let fd = io_uring::types::Fd(socket.as_raw_fd());
                let (command, completion) = match words[0] {
                    1 => (
                        io_uring::opcode::SendZc::new(fd, address, length)
                            .flags(libc::MSG_NOSIGNAL | libc::MSG_WAITALL)
                            .zc_flags(REPORT_USAGE)
                            .build(),
                        Completion::Send {
                            result: None,
                            more: true,
                            notified: false,
                        },
                    ),
                    2 => (
                        io_uring::opcode::Recv::new(fd, address, length)
                            .flags(libc::MSG_WAITALL)
                            .build(),
                        Completion::Receive,
                    ),
                    _ => return Err(-22),
                };
                return Ok((
                    io_uring::squeue::Entry128::from(command)
                        .user_data(self.sequence),
                    completion,
                ));
            }
        };
        let mut bytes = [0u8; 80];
        bytes[0] = words[0].low_half().low_half();
        for i in 1..4 {
            bytes[i * 4..i * 4 + 4].copy_from_slice(&words[i].to_ne_bytes());
        }
        let address = unsafe { frame.buffer.pointer().add(HEADER) }
            .expose_provenance()
            .to_u64();
        bytes[24..32].copy_from_slice(&address.to_ne_bytes());
        bytes[36..40].copy_from_slice(&length.to_ne_bytes());
        for i in 10..16 {
            bytes[i * 4..i * 4 + 4].copy_from_slice(&words[i].to_ne_bytes());
        }
        Ok((
            io_uring::opcode::UringCmd80::new(
                io_uring::types::Fd(file.as_raw_fd()),
                (3 << 30) | (72 << 16) | 0x4e80,
            )
            .cmd(bytes)
            .build()
            .user_data(self.sequence),
            Completion::Nvme,
        ))
    }

    fn collect(&mut self) {
        for cqe in self.io.completion() {
            let id = cqe.user_data();
            if id & CANCEL != 0 {
                self.cancelling -= 1;
                continue;
            }
            let pending =
                self.pending.get_mut(&id).expect("owned I/O completion");
            let bytes = |result: i32| {
                if result < 0 {
                    (result, 0)
                } else {
                    (0, u64::from(result.unsigned_abs()))
                }
            };
            let outcome = match &mut pending.completion {
                Completion::Nvme => Some((cqe.result(), cqe.big_cqe()[0])),
                Completion::Receive => Some(bytes(cqe.result())),
                Completion::Send {
                    result,
                    more,
                    notified,
                } => {
                    if io_uring::cqueue::notif(cqe.flags()) {
                        *notified = true;
                        self.activity.send_notifications += 1;
                        if cqe.result().to_unsigned() & USAGE_COPIED != 0 {
                            self.activity.send_copied += 1;
                        } else if cqe.result() == 0 {
                            self.activity.send_direct += 1;
                        }
                    } else {
                        *result = Some(cqe.result());
                        *more = io_uring::cqueue::more(cqe.flags());
                        self.activity.send_results += 1;
                        self.activity.send_retained += u64::from(*more);
                    }
                    result.filter(|_| !*more || *notified).map(bytes)
                }
            };
            let Some((status, result)) = outcome else {
                continue;
            };
            let pending = self.pending.remove(&id).unwrap();
            self.activity.cancelled += u64::from(status == -libc::ECANCELED);
            self.ready.push_back(Ready {
                pending,
                status,
                result,
            });
            self.activity.completed += 1;
        }
    }

    fn publish(&mut self) {
        while let Some(ready) = self.ready.pop_front() {
            let Ready {
                pending,
                status,
                result,
            } = ready;
            let Pending {
                mut entry,
                frame,
                completion,
                cancel_requested,
            } = pending;
            entry.command = i64::from(status).to_unsigned();
            entry.arguments[2] = result;
            let (index, length) = frame.buffer.into_transfer();
            if self.ring.complete(entry).is_ok() {
                self.activity.published += 1;
                continue;
            }
            // SAFETY: The full CQ kept this allocation's reference here.
            let buffer =
                unsafe { self.arena.attach_device(index, length) }.unwrap();
            self.ready.push_front(Ready {
                pending: Pending {
                    entry,
                    completion,
                    cancel_requested,
                    frame: Frame {
                        buffer,
                        arena: self.arena.id(),
                    },
                },
                status,
                result,
            });
            break;
        }
    }

    /// Advance bounded admission and publish native completions. With `wait`,
    /// a live native operation supplies the wakeup; peer SQ polling stays with
    /// the caller's event loop.
    pub fn progress(&mut self, wait: bool) -> io::Result<Activity> {
        self.collect();
        self.publish();
        while self.pending.len() + self.ready.len() < self.ring.capacity()
            && !self.io.submission().is_full()
        {
            let Some(entry) = self.ring.take_submission() else {
                break;
            };
            let frame = unsafe { receive(&self.arena, entry) }
                .map_err(|_| io::ErrorKind::InvalidData)?;
            self.sequence = self
                .sequence
                .checked_add(1)
                .filter(|id| id & CANCEL == 0)
                .ok_or(io::ErrorKind::Other)?;
            match self.command(&frame, entry) {
                Ok((command, completion)) => {
                    self.activity.payload_bytes +=
                        frame.payload().len().to_u64();
                    // SAFETY: The pending frame and descriptor remain owned
                    // until the CQE. The SQ capacity was checked above.
                    unsafe { self.io.submission().push(&command) }.unwrap();
                    self.pending.insert(
                        self.sequence,
                        Pending {
                            entry,
                            frame,
                            completion,
                            cancel_requested: false,
                        },
                    );
                    self.activity.submitted += 1;
                    self.activity.peak =
                        self.activity.peak.max(self.pending.len());
                }
                Err(status) => self.ready.push_back(Ready {
                    pending: Pending {
                        entry,
                        frame,
                        completion: Completion::Nvme,
                        cancel_requested: false,
                    },
                    status,
                    result: 0,
                }),
            }
        }
        if !self.pending.is_empty() {
            self.io.submit_and_wait(usize::from(wait))?;
            self.collect();
        }
        self.publish();
        Ok(self.activity)
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        // Join native ownership before releasing or recycling any payload.
        if self.join_native().is_err() {
            // Retain the bounded outstanding mappings if the ring itself
            // fails, so native access still owns those pages.
            mem::forget(mem::take(&mut self.pending));
        }
    }
}
