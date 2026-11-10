//! Owned ePipe command frames passed from a shared SQ/CQ to Linux I/O.
//!
//! The peers exchange one allocation reference in each direction. Native
//! io_uring requests address the payload inside that reservation. Only SQE
//! metadata is translated; network copy usage arrives in release notifications.

use alloc::{
    boxed::Box,
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};
use core::mem;
use std::{
    fs::File,
    io,
    os::fd::{AsRawFd, OwnedFd},
    os::unix::fs::FileTypeExt,
};

use wasm_direct_core::primitive::{
    SignedPrimitive, SplitPrimitive, U64Primitive,
};
use wasm_direct_core::subring::Entry;
pub use wasm_direct_core::subring::{
    Arena, Lease, LeaseTransfer, RingError, SubRing, Transfer,
};

use crate::consts;
use crate::consts::subring::{CANCEL, HEADER, REPORT_USAGE, USAGE_COPIED};
use crate::frame::receive;
pub use crate::frame::{Client, Frame, Reply};

pub mod pages;
#[cfg(feature = "rdma")]
pub mod rdma;
pub mod snapshot;
pub mod tcp;

type IoRing =
    io_uring::IoUring<io_uring::squeue::Entry128, io_uring::cqueue::Entry32>;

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
    File,
    #[cfg(feature = "rdma")]
    Rdma {
        receive: bool,
        length: u32,
    },
    Send {
        result: Option<i32>,
        more: bool,
        notified: bool,
    },
}

enum Submission {
    Uring(io_uring::squeue::Entry128, Completion, bool),
    #[cfg(feature = "rdma")]
    Rdma {
        device: u32,
        receive: bool,
        offset: u32,
        length: u32,
    },
}

struct Ready {
    pending: Pending,
    status: i32,
    result: u64,
    observed: bool,
}

#[derive(Copy, Clone, Debug)]
pub enum Event {
    Submission,
    Completion { status: i32, result: u64 },
}

/// An operator-owned instrument borrows an exclusively owned command frame.
pub trait Instrument {
    fn observe(
        &mut self,
        event: Event,
        request: u64,
        frame: &Frame,
    ) -> io::Result<()>;
}

#[derive(Copy, Clone, Debug, Default)]
pub struct Activity {
    pub submitted: u64,
    pub completed: u64,
    pub published: u64,
    pub peak: usize,
    pub payload_bytes: u64,
    pub fixed_buffer_submissions: u64,
    pub send_results: u64,
    pub send_notifications: u64,
    pub send_retained: u64,
    pub send_copied: u64,
    pub send_direct: u64,
    pub cancellations: u64,
    pub cancelled: u64,
    pub disconnected_sockets: u64,
    pub instrument_calls: u64,
    pub instrument_errors: u64,
    #[cfg(feature = "rdma")]
    pub rdma_submitted: u64,
    #[cfg(feature = "rdma")]
    pub rdma_completed: u64,
    #[cfg(feature = "rdma")]
    pub rdma_send_bytes: u64,
    #[cfg(feature = "rdma")]
    pub rdma_receive_bytes: u64,
}

/// Ownership released after a producer and completion consumer have detached.
#[derive(Copy, Clone, Debug, Default)]
pub struct Retirement {
    pub activity: Activity,
    pub unsubmitted: usize,
    pub completed: usize,
    pub failed: usize,
}

/// Native descriptors bound by the operator. Socket and RDMA commands use word
/// 0 for send (1) or receive (2) and word 1 for the target.
/// Socket, RDMA, and direct-file commands select a payload subrange with word 2
/// (byte offset) and word 3 (byte length, or zero for the remaining payload).
/// Direct-file commands carry their file byte offset in words 10 and 11.
/// Successful network and file replies carry the transferred byte count in
/// `Reply::result`.
pub enum Target {
    Nvme(File),
    NvmeAdmin {
        file: File,
        namespace: u32,
    },
    Socket(OwnedFd),
    DirectFile(File),
    #[cfg(feature = "rdma")]
    Rdma(rdma::Queue),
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
    pinned_bytes: usize,
    instruments: BTreeMap<u32, Vec<Box<dyn Instrument>>>,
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
    /// Each I/O NVMe identifier matches its namespace. An administrative
    /// target binds its namespace independently of the queue's target ID.
    /// The operator authorizes commands for every supplied controller and
    /// retains ownership through native completion, including media operations.
    /// Connected sockets and device descriptors stay privately owned.
    /// Retirement aborts outstanding TCP transmissions before releasing
    /// their payload ownership.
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
        let io = IoRing::builder()
            .setup_cqsize(cq)
            .setup_coop_taskrun()
            .setup_taskrun_flag()
            .build(count)?;
        let mut targets = BTreeMap::new();
        for (id, target) in devices {
            if let Target::DirectFile(file) = &target {
                let flags =
                    unsafe { libc::fcntl(file.as_raw_fd(), consts::F_GETFL) };
                if flags < 0 {
                    return Err(io::Error::last_os_error());
                }
                let kind = file.metadata()?.file_type();
                if flags & consts::O_DIRECT == 0
                    || flags & consts::O_APPEND != 0
                    || !(kind.is_file() || kind.is_block_device())
                {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
            }
            #[cfg(feature = "rdma")]
            if let Target::Rdma(queue) = &target {
                if !queue.belongs_to(&arena) {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
            }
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
            pinned_bytes: 0,
            instruments: BTreeMap::new(),
        })
    }

    /// Pin the retained arena once for NVMe data and socket-send submissions.
    /// Call before admitting requests. The kernel's memory-lock limits apply;
    /// the caller receives registration errors directly. Separate NVMe
    /// metadata retains its ordinary per-command kernel mapping.
    pub fn pin_arena(&mut self) -> io::Result<()> {
        if self.pinned_bytes != 0 {
            return Ok(());
        }
        if self.sequence != 0 || !self.idle() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let (address, length) =
            self.arena.region().ok_or(io::ErrorKind::Unsupported)?;
        let buffer = libc::iovec {
            iov_base: address.cast(),
            iov_len: length,
        };
        // SAFETY: This driver retains the arena mapping through registration
        // release. Every command still owns its exclusive frame until its
        // final native completion, including socket-send release notices.
        unsafe {
            self.io.submitter().register_buffers(&[buffer])?;
        }
        self.pinned_bytes = length;
        Ok(())
    }

    pub fn pinned_bytes(&self) -> usize {
        self.pinned_bytes
    }

    pub fn instrument(
        &mut self,
        device: u32,
        instrument: impl Instrument + 'static,
    ) -> io::Result<()> {
        if !self.devices.contains_key(&device) {
            return Err(io::ErrorKind::NotFound.into());
        }
        self.instruments
            .entry(device)
            .or_default()
            .push(Box::new(instrument));
        Ok(())
    }

    fn observe(&mut self, event: Event, request: u64, frame: &Frame) {
        if let Some(instruments) = self.instruments.get_mut(&frame.command()[1])
        {
            for instrument in instruments {
                self.activity.instrument_calls += 1;
                self.activity.instrument_errors += u64::from(
                    instrument.observe(event, request, frame).is_err(),
                );
            }
        }
    }

    pub fn activity(&self) -> Activity {
        self.activity
    }

    pub fn idle(&self) -> bool {
        self.pending.is_empty() && self.ready.is_empty()
    }

    fn join_native(&mut self) -> io::Result<()> {
        #[cfg(feature = "rdma")]
        {
            for target in self.devices.values_mut() {
                if let Target::Rdma(queue) = target {
                    queue.stop()?;
                }
            }
            let requests: Vec<_> = self
                .pending
                .iter()
                .filter_map(|(id, pending)| {
                    matches!(pending.completion, Completion::Rdma { .. })
                        .then_some(*id)
                })
                .collect();
            for id in requests {
                let pending = self.pending.remove(&id).unwrap();
                self.ready.push_back(Ready {
                    pending,
                    status: -consts::ECANCELED,
                    result: 0,
                    observed: false,
                });
                self.activity.cancellations += 1;
                self.activity.cancelled += 1;
                self.activity.completed += 1;
            }
        }
        for (id, target) in &self.devices {
            let Target::Socket(socket) = target else {
                continue;
            };
            if !self.pending.values().any(|pending| {
                pending.entry.device == u64::from(*id)
                    && matches!(pending.completion, Completion::Send { .. })
            }) {
                continue;
            }
            let mut protocol: libc::c_int = 0;
            let mut size = mem::size_of_val(&protocol) as libc::socklen_t;
            // SAFETY: The socket and option storage stay owned here.
            if unsafe {
                libc::getsockopt(
                    socket.as_raw_fd(),
                    consts::SOL_SOCKET,
                    consts::SO_PROTOCOL,
                    (&mut protocol as *mut libc::c_int).cast(),
                    &mut size,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            if protocol == consts::IPPROTO_TCP {
                let address = libc::sockaddr {
                    sa_family: consts::AF_UNSPEC as libc::sa_family_t,
                    sa_data: [0; 14],
                };
                // Cancellation ends an io_uring request, while TCP may still
                // retain its transmitted pages awaiting acknowledgement.
                // Disconnect this retiring owner's connection to release the
                // TCP queues, then join every final notification below.
                if unsafe {
                    libc::connect(
                        socket.as_raw_fd(),
                        &address,
                        mem::size_of_val(&address) as libc::socklen_t,
                    )
                } != 0
                {
                    return Err(io::Error::last_os_error());
                }
                self.activity.disconnected_sockets += 1;
            }
        }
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
        frame: &mut Frame,
        entry: Entry,
    ) -> Result<Submission, i32> {
        let words = frame.command();
        if words[0] & 0xffff_ff00 != 0
            || words[6..10].iter().any(|word| *word != 0)
            || entry.device != u64::from(words[1])
            || entry.command != u64::from(words[0])
        {
            return Err(-22);
        }
        let target = self.devices.get(&words[1]).ok_or(-19)?;
        if entry.arguments[2] != 0
            && !matches!(target, Target::Nvme(_) | Target::NvmeAdmin { .. })
        {
            return Err(-22);
        }
        let length =
            u32::try_from(frame.buffer.len() - HEADER).map_err(|_| -22)?;
        let subrange = || {
            let offset = words[2];
            let remaining = length.checked_sub(offset).ok_or(-22)?;
            let count = if words[3] == 0 { remaining } else { words[3] };
            if count > remaining {
                return Err(-22);
            }
            Ok((offset, count))
        };
        let (file, namespace, operation) = match target {
            Target::Nvme(file) => (file, words[1], 0x4e80),
            Target::NvmeAdmin { file, namespace } => (file, *namespace, 0x4e82),
            Target::DirectFile(file) => {
                if words[4..10]
                    .iter()
                    .chain(words[12..].iter())
                    .any(|word| *word != 0)
                    || !matches!(words[0], 1 | 2)
                {
                    return Err(-22);
                }
                let (offset, count) = subrange()?;
                let position =
                    u64::from(words[10]) | (u64::from(words[11]) << 32);
                if count > i32::MAX as u32
                    || position
                        .checked_add(u64::from(count))
                        .is_none_or(|end| end > i64::MAX as u64)
                {
                    return Err(-22);
                }
                let address = unsafe {
                    frame.buffer.pointer().add(HEADER + offset as usize)
                };
                let fd = io_uring::types::Fd(file.as_raw_fd());
                let fixed = self.pinned_bytes != 0 && count != 0;
                let command = match (words[0], fixed) {
                    (1, true) => {
                        io_uring::opcode::WriteFixed::new(fd, address, count, 0)
                            .offset(position)
                            .build()
                    }
                    (2, true) => {
                        io_uring::opcode::ReadFixed::new(fd, address, count, 0)
                            .offset(position)
                            .build()
                    }
                    (1, false) => {
                        io_uring::opcode::Write::new(fd, address, count)
                            .offset(position)
                            .build()
                    }
                    (2, false) => {
                        io_uring::opcode::Read::new(fd, address, count)
                            .offset(position)
                            .build()
                    }
                    _ => return Err(-22),
                };
                return Ok(Submission::Uring(
                    io_uring::squeue::Entry128::from(command)
                        .user_data(self.sequence),
                    Completion::File,
                    fixed,
                ));
            }
            #[cfg(feature = "rdma")]
            Target::Rdma(_) => {
                if words[4..].iter().any(|word| *word != 0)
                    || !matches!(words[0], 1 | 2)
                {
                    return Err(-22);
                }
                let (offset, length) = subrange()?;
                return Ok(Submission::Rdma {
                    device: words[1],
                    receive: words[0] == 2,
                    offset,
                    length,
                });
            }
            Target::Socket(socket) => {
                let (offset, length) = subrange()?;
                if length > i32::MAX.unsigned_abs()
                    || words[4..].iter().any(|word| *word != 0)
                {
                    return Err(-22);
                }
                let address = unsafe {
                    frame.buffer.pointer().add(HEADER + offset as usize)
                };
                let fd = io_uring::types::Fd(socket.as_raw_fd());
                let (command, completion) = match words[0] {
                    1 => (
                        io_uring::opcode::SendZc::new(fd, address, length)
                            .buf_index(
                                (self.pinned_bytes != 0 && length != 0)
                                    .then_some(0),
                            )
                            .flags(consts::MSG_NOSIGNAL | consts::MSG_WAITALL)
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
                            .flags(consts::MSG_WAITALL)
                            .build(),
                        Completion::Receive,
                    ),
                    _ => return Err(-22),
                };
                return Ok(Submission::Uring(
                    io_uring::squeue::Entry128::from(command)
                        .user_data(self.sequence),
                    completion,
                    self.pinned_bytes != 0 && length != 0 && words[0] == 1,
                ));
            }
        };
        let dma_length =
            frame.dma_length(entry.arguments[2]).map_err(|_| -22)?;
        let (data, metadata) = frame.parts().map_err(|_| -22)?;
        if operation == 0x4e82 && !metadata.is_empty() {
            return Err(-22);
        }
        if dma_length > data.len() {
            // SAFETY: The exclusive frame owns the complete reservation. Its
            // logical data ends before this private, metadata-free DMA tail.
            // dma_length bounds the tail within that retained reservation.
            unsafe {
                frame
                    .buffer
                    .pointer()
                    .add(HEADER + data.len())
                    .write_bytes(0, dma_length - data.len());
            }
        }
        let mut bytes = [0u8; 80];
        bytes[0] = words[0].low_half().low_half();
        for i in 1..4 {
            bytes[i * 4..i * 4 + 4].copy_from_slice(&words[i].to_ne_bytes());
        }
        bytes[4..8].copy_from_slice(&namespace.to_ne_bytes());
        let address = data.as_ptr().expose_provenance().to_u64();
        if !metadata.is_empty() {
            bytes[16..24].copy_from_slice(
                &metadata.as_ptr().expose_provenance().to_u64().to_ne_bytes(),
            );
            bytes[32..36].copy_from_slice(
                &u32::try_from(metadata.len())
                    .map_err(|_| -22)?
                    .to_ne_bytes(),
            );
        }
        bytes[24..32].copy_from_slice(&address.to_ne_bytes());
        bytes[36..40].copy_from_slice(
            &u32::try_from(dma_length).map_err(|_| -22)?.to_ne_bytes(),
        );
        for i in 10..16 {
            bytes[i * 4..i * 4 + 4].copy_from_slice(&words[i].to_ne_bytes());
        }
        Ok(Submission::Uring(
            io_uring::opcode::UringCmd80::new(
                io_uring::types::Fd(file.as_raw_fd()),
                (3 << 30) | (72 << 16) | operation,
            )
            .cmd(bytes)
            .buf_index((self.pinned_bytes != 0 && dma_length != 0).then_some(0))
            .build()
            .user_data(self.sequence),
            Completion::Nvme,
            self.pinned_bytes != 0 && dma_length != 0,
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
                Completion::Receive | Completion::File => {
                    Some(bytes(cqe.result()))
                }
                #[cfg(feature = "rdma")]
                Completion::Rdma { .. } => {
                    unreachable!("RNIC uses its owned CQ")
                }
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
            self.activity.cancelled += u64::from(status == -consts::ECANCELED);
            self.ready.push_back(Ready {
                pending,
                status,
                result,
                observed: false,
            });
            self.activity.completed += 1;
        }
    }

    #[cfg(feature = "rdma")]
    fn collect_rdma(&mut self) -> io::Result<()> {
        for (device, target) in &mut self.devices {
            let Target::Rdma(queue) = target else {
                continue;
            };
            while let Some(cqe) = queue.poll()? {
                let pending = self
                    .pending
                    .get(&cqe.request)
                    .ok_or(io::ErrorKind::InvalidData)?;
                let Completion::Rdma { receive, length } = pending.completion
                else {
                    return Err(io::ErrorKind::InvalidData.into());
                };
                if pending.entry.device != u64::from(*device)
                    || (cqe.status == 0 && receive && cqe.bytes > length)
                {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let (status, result) = if cqe.status == 0 {
                    let bytes =
                        u64::from(if receive { cqe.bytes } else { length });
                    if receive {
                        self.activity.rdma_receive_bytes += bytes;
                    } else {
                        self.activity.rdma_send_bytes += bytes;
                    }
                    (0, bytes)
                } else {
                    (
                        -consts::EIO,
                        (u64::from(cqe.status) << 32) | u64::from(cqe.vendor),
                    )
                };
                let pending = self.pending.remove(&cqe.request).unwrap();
                self.ready.push_back(Ready {
                    pending,
                    status,
                    result,
                    observed: false,
                });
                self.activity.rdma_completed += 1;
                self.activity.completed += 1;
            }
        }
        Ok(())
    }

    fn publish(&mut self) {
        while let Some(ready) = self.ready.pop_front() {
            let Ready {
                pending,
                status,
                result,
                observed,
            } = ready;
            if !observed {
                self.observe(
                    Event::Completion { status, result },
                    pending.entry.request,
                    &pending.frame,
                );
            }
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
                observed: true,
            });
            break;
        }
    }

    /// Sleep until a native CQ becomes ready, with a bound for control changes.
    pub fn wait_ready(&mut self, milliseconds: i32) -> io::Result<()> {
        if milliseconds < 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let before = self.activity.completed;
        let mut descriptors = Vec::with_capacity(self.devices.len() + 1);
        descriptors.push(libc::pollfd {
            fd: self.io.as_raw_fd(),
            events: consts::POLLIN,
            revents: 0,
        });
        #[cfg(feature = "rdma")]
        for target in self.devices.values_mut() {
            if let Target::Rdma(queue) = target {
                descriptors.push(libc::pollfd {
                    fd: queue.notification()?,
                    events: consts::POLLIN,
                    revents: 0,
                });
            }
        }
        self.progress(false)?;
        if self.activity.completed != before || !self.ready.is_empty() {
            return Ok(());
        }
        // Every fd stays owned by this driver throughout the bounded wait.
        let ready = unsafe {
            libc::poll(
                descriptors.as_mut_ptr(),
                descriptors.len() as libc::nfds_t,
                milliseconds,
            )
        };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
        if descriptors.iter().any(|descriptor| {
            descriptor.revents & (consts::POLLERR | consts::POLLNVAL) != 0
        }) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.progress(false)?;
        Ok(())
    }

    /// Advance bounded admission and publish native completions. With `wait`,
    /// io_uring supplies the wakeup while it owns every pending operation.
    /// Pending RDMA operations use bounded CQ polling; the caller's event loop
    /// schedules subsequent calls and peer SQ polling.
    pub fn progress(&mut self, wait: bool) -> io::Result<Activity> {
        self.collect();
        #[cfg(feature = "rdma")]
        self.collect_rdma()?;
        self.publish();
        while self.pending.len() + self.ready.len() < self.ring.capacity()
            && !self.io.submission().is_full()
        {
            let Some(entry) = self.ring.take_submission() else {
                break;
            };
            let mut frame = unsafe { receive(&self.arena, entry) }
                .map_err(|_| io::ErrorKind::InvalidData)?;
            self.sequence = self
                .sequence
                .checked_add(1)
                .filter(|id| id & CANCEL == 0)
                .ok_or(io::ErrorKind::Other)?;
            match self.command(&mut frame, entry) {
                Ok(command) => {
                    self.observe(Event::Submission, entry.request, &frame);
                    let (completion, fixed) = match command {
                        Submission::Uring(command, completion, fixed) => {
                            // SAFETY: The retained frame owns its payload until
                            // CQE. The SQ capacity was checked above.
                            unsafe { self.io.submission().push(&command) }
                                .unwrap();
                            (completion, fixed)
                        }
                        #[cfg(feature = "rdma")]
                        Submission::Rdma {
                            device,
                            receive,
                            offset,
                            length,
                        } => {
                            let Target::Rdma(queue) =
                                self.devices.get_mut(&device).unwrap()
                            else {
                                unreachable!();
                            };
                            let posted = unsafe {
                                queue.post(
                                    self.sequence,
                                    frame
                                        .buffer
                                        .pointer()
                                        .add(HEADER + offset as usize),
                                    length,
                                    receive,
                                )
                            };
                            if let Err(error) = posted {
                                self.ready.push_back(Ready {
                                    pending: Pending {
                                        entry,
                                        frame,
                                        completion: Completion::Rdma {
                                            receive,
                                            length,
                                        },
                                        cancel_requested: false,
                                    },
                                    status: -error
                                        .raw_os_error()
                                        .unwrap_or(consts::EIO),
                                    result: 0,
                                    observed: false,
                                });
                                continue;
                            }
                            self.activity.rdma_submitted += 1;
                            (Completion::Rdma { receive, length }, false)
                        }
                    };
                    self.activity.payload_bytes +=
                        (frame.buffer.len() - HEADER).to_u64();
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
                    self.activity.fixed_buffer_submissions += u64::from(fixed);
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
                    observed: false,
                }),
            }
        }
        if !self.pending.is_empty() {
            #[cfg(feature = "rdma")]
            let wait = wait
                && !self.pending.values().any(|pending| {
                    matches!(pending.completion, Completion::Rdma { .. })
                });
            let enter = {
                let queue = self.io.submission();
                wait || !queue.is_empty()
                    || queue.cq_overflow()
                    || queue.taskrun()
            };
            if enter {
                self.io.submit_and_wait(usize::from(wait))?;
            }
            self.collect();
            #[cfg(feature = "rdma")]
            self.collect_rdma()?;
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
        if self.pinned_bytes != 0
            && self.io.submitter().unregister_buffers().is_err()
        {
            // Preserve the owner if registration release itself fails. The
            // ring closes next, while this bounded mapping remains retained.
            mem::forget(self.arena.clone());
        }
    }
}
