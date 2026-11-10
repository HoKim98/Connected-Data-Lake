use alloc::{
    boxed::Box,
    collections::{BTreeMap, VecDeque},
    rc::Rc,
    vec::Vec,
};
use core::{
    mem, ptr,
    sync::atomic::{AtomicU32, Ordering},
};
use std::{
    fs::File,
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

use io_uring::{cqueue, opcode, types};
use wasm_direct_core::subring::{Arena, DeviceBuffer, Entry, SubRing};

use crate::{
    consts,
    receive::{Area, Client, Fragment},
};

type Ring = io_uring::IoUring<io_uring::squeue::Entry, cqueue::Entry32>;
const REGISTER_IFQ: u32 = 32;
const REGISTER_CTRL: u32 = 36;
const OFFSET_MASK: u64 = (1u64 << types::IORING_ZCRX_AREA_SHIFT) - 1;

#[repr(C)]
struct Control {
    id: u32,
    operation: u32,
    reserved: [u64; 2],
    payload: [u64; 6],
}

struct Mapping {
    pointer: *mut u8,
    length: usize,
}

impl Mapping {
    fn new(length: usize, file: Option<&File>) -> io::Result<Self> {
        let (flags, fd) = match file {
            Some(file) => (consts::MAP_SHARED, file.as_raw_fd()),
            None => (consts::MAP_PRIVATE | consts::MAP_ANONYMOUS, -1),
        };
        let pointer = unsafe {
            libc::mmap(
                ptr::null_mut(),
                length,
                consts::PROT_READ | consts::PROT_WRITE,
                flags,
                fd,
                0,
            )
        };
        if pointer == consts::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            pointer: pointer.cast(),
            length,
        })
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // Dedicated mappings prevent allocator reuse while asynchronous
        // ring destruction still retains pinned physical pages.
        unsafe {
            libc::munmap(self.pointer.cast(), self.length);
        }
    }
}

#[derive(Copy, Clone, Debug, Default)]
pub struct Activity {
    pub received_bytes: u64,
    pub received_fragments: u64,
    pub published_fragments: u64,
    pub returned_fragments: u64,
    pub peak_live: usize,
    pub closed_sockets: u64,
    pub exhausted: u64,
}

#[derive(Copy, Clone, Debug)]
pub enum Binding {
    Queue {
        interface: u32,
        queue: u32,
    },
    /// Linux 7.1 memory-only registration exercises the kernel copy path.
    KernelMemory,
}

struct Socket {
    fd: OwnedFd,
    active: bool,
    retry: bool,
}
#[derive(Copy, Clone)]
struct Held {
    entry: Entry,
    offset: u64,
    published: bool,
}

/// Kernel-selected receive fragments use CQ tickets and SQ returns. The
/// private ePipe allocation contains only receive data; queue and allocator
/// metadata stay outside the registered DMA interval.
pub struct Receiver {
    io: Option<Ring>,
    sockets: BTreeMap<u64, Socket>,
    arena: Arena,
    buffer: DeviceBuffer,
    area: Area,
    file: File,
    ring: SubRing,
    refill: Mapping,
    offsets: types::io_uring_zcrx_ifq_reg,
    area_token: u64,
    tail: u32,
    flushed: u32,
    ticket: u64,
    live: usize,
    stopping: bool,
    held: BTreeMap<u64, Held>,
    ready: VecDeque<Entry>,
    activity: Activity,
}

impl Receiver {
    /// The operator supplies a dedicated RX queue with header/data
    /// splitting, flow steering and ordinary RSS traffic excluded.
    /// Queue configuration stays under the operator's ownership. Pool
    /// capacity selects the ePipe reservation geometry; each buffer
    /// registration stays in this pool.
    ///
    /// # Safety
    /// The ring peers obey receive::Client's ticket protocol. The caller
    /// grants this receiver exclusive CQ publication and SQ return
    /// consumption.
    pub unsafe fn new(
        ring: SubRing,
        arena_id: u64,
        pool_capacity: usize,
        binding: Binding,
        entries: u32,
    ) -> io::Result<Self> {
        let page = unsafe { libc::sysconf(consts::_SC_PAGESIZE) };
        if page <= 0
            || entries < 2
            || !entries.is_power_of_two()
            || entries > 32768
            || arena_id == ring.arena()
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let page = page as usize;
        let chunk =
            Arena::chunk_bytes(pool_capacity).map_err(io::Error::from)?;
        let mapping_bytes = chunk
            .checked_mul(4)
            .filter(|size| *size <= isize::MAX as usize)
            .ok_or(io::ErrorKind::InvalidInput)?;
        let fd = unsafe {
            libc::memfd_create(
                c"sigbpf-tcp-rx".as_ptr(),
                consts::MFD_CLOEXEC | consts::MFD_ALLOW_SEALING,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        file.set_len(mapping_bytes as u64)?;
        if unsafe {
            libc::fcntl(
                fd,
                consts::F_ADD_SEALS,
                consts::F_SEAL_GROW
                    | consts::F_SEAL_SHRINK
                    | consts::F_SEAL_SEAL,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        let mapping = Rc::new(Mapping::new(mapping_bytes, Some(&file))?);
        let arena = unsafe {
            Arena::format_region(
                arena_id,
                mapping.pointer.cast(),
                mapping_bytes,
                pool_capacity,
                1,
                mapping.clone(),
            )
        }
        .map_err(io::Error::from)?;
        let buffer = arena
            .allocate()
            .map_err(io::Error::from)?
            .zeroed_device(chunk)
            .map_err(io::Error::from)?;
        let offset = buffer.pointer().align_offset(page);
        let bytes = chunk
            .checked_sub(offset)
            .map(|n| n / page * page)
            .filter(|n| *n >= page)
            .ok_or(io::ErrorKind::InvalidInput)?;
        let area = Area {
            arena: arena_id,
            capacity: pool_capacity,
            mapping_bytes,
            index: buffer.index(),
            allocation_bytes: buffer.len() as u64,
            offset,
            bytes,
        };
        let refill_bytes = (page
            + entries as usize * mem::size_of::<types::io_uring_zcrx_rqe>())
        .next_multiple_of(page);
        let refill = Mapping::new(refill_bytes, None)?;
        let mut region = types::io_uring_region_desc {
            user_addr: refill.pointer as u64,
            size: refill_bytes as u64,
            flags: types::IORING_MEM_REGION_TYPE_USER,
            ..Default::default()
        };
        let mut registration = types::io_uring_zcrx_area_reg {
            addr: unsafe { buffer.pointer().add(offset) } as u64,
            len: bytes as u64,
            ..Default::default()
        };
        let (interface, rx_queue, flags) = match binding {
            Binding::Queue { interface, queue } => (interface, queue, 0),
            Binding::KernelMemory => (0, 0, 2),
        };
        let mut offsets = types::io_uring_zcrx_ifq_reg {
            if_idx: interface,
            if_rxq: rx_queue,
            flags,
            rq_entries: entries,
            area_ptr: &mut registration as *mut _ as u64,
            region_ptr: &mut region as *mut _ as u64,
            ..Default::default()
        };
        let io = Ring::builder()
            .setup_single_issuer()
            .setup_defer_taskrun()
            .setup_taskrun_flag()
            .setup_cqsize(entries)
            .build(entries.min(256))?;
        register(io.as_raw_fd(), REGISTER_IFQ, &mut offsets, 1)?;
        let header_end =
            usize::try_from(offsets.offsets.head.max(offsets.offsets.tail))
                .ok()
                .and_then(|n| n.checked_add(mem::size_of::<AtomicU32>()));
        let data_end = (offsets.offsets.rqes as usize).checked_add(
            offsets.rq_entries as usize
                * mem::size_of::<types::io_uring_zcrx_rqe>(),
        );
        if offsets.rq_entries != entries
            || header_end.is_none_or(|n| n > refill.length)
            || data_end.is_none_or(|n| n > refill.length)
            || offsets.offsets.head % 4 != 0
            || offsets.offsets.tail % 4 != 0
            || offsets.offsets.rqes % 8 != 0
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // Kernel output pointers are registration-only stack addresses.
        offsets.area_ptr = 0;
        offsets.region_ptr = 0;
        Ok(Self {
            io: Some(io),
            sockets: BTreeMap::new(),
            arena,
            buffer,
            area,
            file,
            ring,
            refill,
            offsets,
            area_token: registration.rq_area_token,
            tail: 0,
            flushed: 0,
            ticket: 0,
            live: 0,
            stopping: false,
            held: BTreeMap::new(),
            ready: VecDeque::new(),
            activity: Activity::default(),
        })
    }

    /// # Safety
    /// The recipient consumes this reference exactly once with
    /// receive::Client. Its arena stays dedicated to this pool for the
    /// entire attachment.
    pub unsafe fn handoff(&self) -> io::Result<(File, Area)> {
        let file = self.file.try_clone()?;
        unsafe { self.buffer.handoff() }.map_err(io::Error::from)?;
        Ok((file, self.area))
    }

    pub fn client(&self) -> io::Result<Client> {
        let ring = self.ring.endpoint().map_err(io::Error::from)?;
        unsafe { self.buffer.handoff() }.map_err(io::Error::from)?;
        unsafe { Client::attach(&self.arena, self.area, ring) }
            .map_err(io::Error::from)
    }

    pub fn area(&self) -> Area {
        self.area
    }

    /// Pin the complete receive arena and export its physical page sequence.
    /// A VM supervisor maps the shared RAM backing file in this page order.
    ///
    /// # Safety
    /// The receiver retains its registration until every remote mapping and
    /// native device operation has detached. The supervisor translates these
    /// physical offsets through the VM's RAM layout and authorizes that access.
    pub unsafe fn physical_offsets(&mut self) -> io::Result<(usize, Vec<u64>)> {
        let mapping = Mapping::new(self.area.mapping_bytes, Some(&self.file))?;
        let vector = libc::iovec {
            iov_base: mapping.pointer.cast(),
            iov_len: mapping.length,
        };
        // The ring retains physical page pins after this temporary alias ends.
        unsafe {
            self.io
                .as_ref()
                .unwrap()
                .submitter()
                .register_buffers(&[vector])?
        };
        super::pages::offsets(mapping.pointer, mapping.length)
    }

    pub fn storage(
        &self,
        file: File,
        namespace: u32,
        block_bytes: u32,
        entries: u32,
    ) -> io::Result<Storage> {
        unsafe { self.buffer.handoff() }.map_err(io::Error::from)?;
        unsafe {
            Storage::attach(
                self.arena.clone(),
                self.area,
                file,
                namespace,
                block_bytes,
                entries,
            )
        }
    }

    pub fn file_storage(
        &self,
        file: File,
        block_bytes: u32,
        entries: u32,
    ) -> io::Result<Storage> {
        unsafe { self.buffer.handoff() }.map_err(io::Error::from)?;
        unsafe {
            Storage::direct_file(
                self.arena.clone(),
                self.area,
                file,
                block_bytes,
                entries,
            )
        }
    }

    pub fn activity(&self) -> Activity {
        self.activity
    }

    pub fn start(&mut self, id: u64, socket: OwnedFd) -> io::Result<()> {
        if self.stopping || id == 0 || self.sockets.contains_key(&id) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut kind: libc::c_int = 0;
        let mut length = mem::size_of_val(&kind) as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                consts::SOL_SOCKET,
                consts::SO_PROTOCOL,
                (&mut kind as *mut libc::c_int).cast(),
                &mut length,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        if kind != consts::IPPROTO_TCP {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let command = opcode::RecvZc::new(types::Fd(socket.as_raw_fd()), 0)
            .ifq(self.offsets.zcrx_id)
            .build()
            .user_data(id);
        unsafe { self.io.as_mut().unwrap().submission().push(&command) }
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        self.sockets.insert(
            id,
            Socket {
                fd: socket,
                active: true,
                retry: false,
            },
        );
        self.io.as_mut().unwrap().submit()?;
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.flushed == self.tail {
            return Ok(());
        }
        let mut control = Control {
            id: self.offsets.zcrx_id,
            operation: 0,
            reserved: [0; 2],
            payload: [0; 6],
        };
        register(
            self.io.as_ref().unwrap().as_raw_fd(),
            REGISTER_CTRL,
            &mut control,
            0,
        )?;
        self.flushed = self.tail;
        Ok(())
    }

    fn recycle(&mut self, held: Held) -> io::Result<()> {
        let head_pointer = unsafe {
            self.refill
                .pointer
                .add(self.offsets.offsets.head as usize)
                .cast::<AtomicU32>()
        };
        if self
            .tail
            .wrapping_sub(unsafe { &*head_pointer }.load(Ordering::Acquire))
            >= self.offsets.rq_entries
        {
            self.flush()?;
            if self
                .tail
                .wrapping_sub(unsafe { &*head_pointer }.load(Ordering::Acquire))
                >= self.offsets.rq_entries
            {
                return Err(io::ErrorKind::WouldBlock.into());
            }
        }
        let slot = self.tail & (self.offsets.rq_entries - 1);
        let rqe = types::io_uring_zcrx_rqe {
            off: held.offset,
            len: held.entry.arguments[1] as u32,
            __pad: 0,
        };
        unsafe {
            self.refill
                .pointer
                .add(self.offsets.offsets.rqes as usize)
                .cast::<types::io_uring_zcrx_rqe>()
                .add(slot as usize)
                .write(rqe);
            self.tail = self.tail.wrapping_add(1);
            (&*self
                .refill
                .pointer
                .add(self.offsets.offsets.tail as usize)
                .cast::<AtomicU32>())
                .store(self.tail, Ordering::Release);
        }
        self.activity.returned_fragments += 1;
        Ok(())
    }

    pub fn progress(&mut self) -> io::Result<Activity> {
        while let Some(entry) = self.ring.take_submission() {
            let held = *self
                .held
                .get(&entry.request)
                .ok_or(io::ErrorKind::InvalidData)?;
            if !held.published || held.entry != entry {
                return Err(io::ErrorKind::InvalidData.into());
            }
            self.recycle(held)?;
            self.held.remove(&entry.request);
            self.live -= 1;
        }
        self.flush()?;
        let io = self.io.as_mut().unwrap();
        for (&id, socket) in &mut self.sockets {
            if socket.retry && !io.submission().is_full() {
                let command =
                    opcode::RecvZc::new(types::Fd(socket.fd.as_raw_fd()), 0)
                        .ifq(self.offsets.zcrx_id)
                        .build()
                        .user_data(id);
                unsafe { io.submission().push(&command) }.unwrap();
                socket.active = true;
                socket.retry = false;
            }
        }
        io.submit_and_wait(0)?;
        let completions: Vec<_> = io.completion().collect();
        for cqe in completions {
            let socket = self
                .sockets
                .get_mut(&cqe.user_data())
                .ok_or(io::ErrorKind::InvalidData)?;
            if !socket.active {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if !cqueue::more(cqe.flags()) {
                socket.active = false;
            }
            if cqe.result() <= 0 {
                if !self.stopping
                    && [-consts::ENOMEM, -consts::ENOBUFS, -consts::ENOSPC]
                        .contains(&cqe.result())
                {
                    socket.retry = true;
                    self.activity.exhausted += 1;
                    continue;
                }
                self.ready.push_back(Entry {
                    request: 0,
                    device: cqe.user_data(),
                    command: i64::from(cqe.result()) as u64,
                    arguments: [0, 0, self.area.arena, 0],
                });
                self.activity.closed_sockets += 1;
                continue;
            }
            let raw_offset = cqe.big_cqe()[0];
            let offset = raw_offset & OFFSET_MASK;
            let length = cqe.result() as u64;
            if raw_offset & !OFFSET_MASK != self.area_token
                || cqe.big_cqe()[1] != 0
                || offset
                    .checked_add(length)
                    .is_none_or(|end| end > self.area.bytes as u64)
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            self.ticket =
                self.ticket.checked_add(1).ok_or(io::ErrorKind::Other)?;
            let entry = Entry {
                request: self.ticket,
                device: cqe.user_data(),
                command: 0,
                arguments: [offset, length, self.area.arena, 0],
            };
            self.held.insert(
                self.ticket,
                Held {
                    entry,
                    offset: raw_offset,
                    published: false,
                },
            );
            self.ready.push_back(entry);
            self.activity.received_fragments += 1;
            self.activity.received_bytes += length;
        }
        while let Some(entry) = self.ready.front().copied() {
            if entry.request != 0 && self.live == self.ring.capacity() {
                break;
            }
            if self.ring.complete(entry).is_err() {
                break;
            }
            self.ready.pop_front();
            if entry.request != 0 {
                self.held.get_mut(&entry.request).unwrap().published = true;
                self.live += 1;
                self.activity.published_fragments += 1;
                self.activity.peak_live =
                    self.activity.peak_live.max(self.live);
            }
        }
        Ok(self.activity)
    }

    pub fn idle(&self) -> bool {
        self.held.is_empty()
            && self.ready.is_empty()
            && self
                .sockets
                .values()
                .all(|socket| !socket.active && !socket.retry)
    }

    pub fn stop(&mut self) -> io::Result<()> {
        self.stopping = true;
        for socket in self.sockets.values_mut() {
            socket.retry = false;
            unsafe {
                libc::shutdown(socket.fd.as_raw_fd(), consts::SHUT_RD);
            }
        }
        let io = self.io.as_mut().unwrap();
        io.submit()?;
        match io
            .submitter()
            .register_sync_cancel(None, types::CancelBuilder::any())
        {
            Ok(()) => Ok(()),
            Err(error) if error.raw_os_error() == Some(consts::ENOENT) => {
                Ok(())
            }
            Err(error) => Err(error),
        }
    }
}

impl Drop for Receiver {
    fn drop(&mut self) {
        if let Err(error) = self.stop() {
            ::wasm_direct_core::tracing::warn!(
                "failed to stop a receiver: {error}"
            );
        }
        drop(self.io.take());
    }
}

#[derive(Copy, Clone, Debug)]
pub enum StorageOperation {
    Write,
    Compare,
}

pub struct Stored {
    pub request: u64,
    pub status: i32,
    pub result: u64,
    pub fixed_buffer: bool,
    pub fragments: Vec<Fragment>,
}

struct StoragePending {
    fragments: Vec<Fragment>,
    _vectors: Box<[libc::iovec]>,
    fixed_buffer: bool,
}

#[derive(Copy, Clone)]
enum StorageTarget {
    Namespace(u32),
    DirectFile,
}

/// Submit retained receive fragments to NVMe commands or direct file writes.
/// Only scatter-list metadata is allocated here for each submission.
pub struct Storage {
    io: Option<io_uring::IoUring<io_uring::squeue::Entry128, cqueue::Entry32>>,
    file: File,
    arena: Arena,
    area: Area,
    _buffer: DeviceBuffer,
    target: StorageTarget,
    block_bytes: u32,
    virtual_boundary: usize,
    pending: BTreeMap<u64, StoragePending>,
}

impl Storage {
    /// # Safety
    /// `area` hands over one live pool allocation reference. Its mapping and
    /// receive tickets remain coherent with the producer. The operator binds
    /// an authorized NVMe namespace with the supplied logical block size.
    /// Each submitted fragment keeps its kernel receive reference until the
    /// downstream NVMe completion releases it.
    pub unsafe fn attach(
        arena: Arena,
        area: Area,
        file: File,
        namespace: u32,
        block_bytes: u32,
        entries: u32,
    ) -> io::Result<Self> {
        unsafe {
            Self::attach_target(
                arena,
                area,
                file,
                StorageTarget::Namespace(namespace),
                block_bytes,
                entries,
            )
        }
    }

    /// Attach a direct-I/O file as a receive-fragment sink. Completion
    /// status reports the native byte count. The operator retains the file
    /// through any required durability operation after the final CQE.
    ///
    /// # Safety
    /// The arena and receive references obey `attach`'s ownership rules.
    /// The operator owns the file extents and supplies their I/O granularity.
    pub unsafe fn direct_file(
        arena: Arena,
        area: Area,
        file: File,
        block_bytes: u32,
        entries: u32,
    ) -> io::Result<Self> {
        unsafe {
            Self::attach_target(
                arena,
                area,
                file,
                StorageTarget::DirectFile,
                block_bytes,
                entries,
            )
        }
    }

    unsafe fn attach_target(
        arena: Arena,
        area: Area,
        file: File,
        target: StorageTarget,
        block_bytes: u32,
        entries: u32,
    ) -> io::Result<Self> {
        let buffer =
            unsafe { arena.attach_device(area.index, area.allocation_bytes) }
                .map_err(io::Error::from)?;
        match target {
            StorageTarget::Namespace(0) => {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            StorageTarget::DirectFile => {
                let flags =
                    unsafe { libc::fcntl(file.as_raw_fd(), consts::F_GETFL) };
                if flags < 0 {
                    return Err(io::Error::last_os_error());
                }
                if flags & consts::O_DIRECT == 0
                    || flags & consts::O_APPEND != 0
                    || flags & consts::O_ACCMODE == consts::O_RDONLY
                {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
            }
            StorageTarget::Namespace(_) => {}
        }
        if area.arena != arena.id()
            || area.bytes == 0
            || area
                .offset
                .checked_add(area.bytes)
                .is_none_or(|end| end > buffer.len())
            || block_bytes < 512
            || !block_bytes.is_power_of_two()
            || entries == 0
            || !entries.is_power_of_two()
            || entries > 32768
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let io = io_uring::IoUring::<
            io_uring::squeue::Entry128,
            cqueue::Entry32,
        >::builder()
        .build(entries)?;
        let vector = libc::iovec {
            iov_base: unsafe { buffer.pointer().add(area.offset) }.cast(),
            iov_len: area.bytes,
        };
        unsafe { io.submitter().register_buffers(&[vector])? };
        Ok(Self {
            io: Some(io),
            file,
            arena,
            area,
            _buffer: buffer,
            target,
            block_bytes,
            virtual_boundary: 0,
            pending: BTreeMap::new(),
        })
    }

    /// Bind the block queue's `virt_boundary_mask`. Gaps inside this
    /// boundary use ordinary vectors so the kernel can satisfy the device's
    /// scatter restrictions. The receive references remain pinned and live
    /// through completion in both paths.
    pub fn virtual_boundary(&mut self, mask: usize) -> io::Result<()> {
        if !self.idle()
            || mask
                .checked_add(1)
                .is_none_or(|size| !size.is_power_of_two())
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.virtual_boundary = mask;
        Ok(())
    }

    /// Enqueue an owned scatter list. Admission failure returns every
    /// fragment; successful publication retains them through the native CQE.
    pub fn submit(
        &mut self,
        request: u64,
        operation: StorageOperation,
        block: u64,
        fragments: Vec<Fragment>,
    ) -> Result<(), (io::Error, Vec<Fragment>)> {
        let prepare = || -> io::Result<_> {
            if fragments.is_empty()
                || fragments.len() > 1024
                || self.pending.contains_key(&request)
                || fragments.iter().any(|fragment| {
                    !fragment.belongs_to(&self.arena, self.area)
                })
            {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let bytes = fragments
                .iter()
                .try_fold(0usize, |bytes, fragment| {
                    bytes.checked_add(fragment.bytes().len())
                })
                .ok_or(io::ErrorKind::InvalidInput)?;
            let blocks = bytes / self.block_bytes as usize;
            if bytes % self.block_bytes as usize != 0
                || blocks == 0
                || blocks > 65536
                || block.checked_add(blocks as u64 - 1).is_none()
            {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let mut vectors: Vec<libc::iovec> =
                Vec::with_capacity(fragments.len());
            for fragment in &fragments {
                let data = fragment.bytes();
                if let Some(last) = vectors.last_mut()
                    && (last.iov_base as usize).checked_add(last.iov_len)
                        == Some(data.as_ptr() as usize)
                {
                    last.iov_len += data.len();
                } else {
                    vectors.push(libc::iovec {
                        iov_base: data.as_ptr().cast_mut().cast(),
                        iov_len: data.len(),
                    });
                }
            }
            let fixed_buffer = matches!(self.target, StorageTarget::DirectFile)
                || vectors.windows(2).all(|pair| {
                    let end = pair[0].iov_base as usize + pair[0].iov_len;
                    (end | pair[1].iov_base as usize) & self.virtual_boundary
                        == 0
                });
            let vectors = vectors.into_boxed_slice();
            if let StorageTarget::DirectFile = self.target {
                if !matches!(operation, StorageOperation::Write) {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                let offset = block
                    .checked_mul(u64::from(self.block_bytes))
                    .filter(|offset| {
                        offset
                            .checked_add(bytes as u64)
                            .is_some_and(|end| end <= i64::MAX as u64)
                    })
                    .ok_or(io::ErrorKind::InvalidInput)?;
                let command = opcode::WritevFixed::new(
                    types::Fd(self.file.as_raw_fd()),
                    vectors.as_ptr(),
                    vectors.len() as u32,
                    0,
                )
                .offset(offset)
                .build()
                .user_data(request)
                .into();
                return Ok((vectors, command, true));
            }
            let StorageTarget::Namespace(namespace) = self.target else {
                unreachable!();
            };
            let mut bytes = [0u8; 80];
            bytes[0] = match operation {
                StorageOperation::Write => 1,
                StorageOperation::Compare => 5,
            };
            bytes[4..8].copy_from_slice(&namespace.to_ne_bytes());
            bytes[24..32]
                .copy_from_slice(&(vectors.as_ptr() as u64).to_ne_bytes());
            bytes[36..40]
                .copy_from_slice(&(vectors.len() as u32).to_ne_bytes());
            bytes[40..48].copy_from_slice(&block.to_ne_bytes());
            bytes[48..52].copy_from_slice(&((blocks - 1) as u32).to_ne_bytes());
            let command = opcode::UringCmd80::new(
                types::Fd(self.file.as_raw_fd()),
                (3 << 30) | (72 << 16) | 0x4e81,
            )
            .cmd(bytes)
            .buf_index(fixed_buffer.then_some(0))
            .build()
            .user_data(request);
            Ok((vectors, command, fixed_buffer))
        };
        let (vectors, command, fixed_buffer) = match prepare() {
            Ok(prepared) => prepared,
            Err(error) => return Err((error, fragments)),
        };
        if unsafe { self.io.as_mut().unwrap().submission().push(&command) }
            .is_err()
        {
            return Err((io::ErrorKind::WouldBlock.into(), fragments));
        }
        self.pending.insert(
            request,
            StoragePending {
                fragments,
                _vectors: vectors,
                fixed_buffer,
            },
        );
        Ok(())
    }

    pub fn progress(&mut self, wait: bool) -> io::Result<Vec<Stored>> {
        let io = self.io.as_mut().unwrap();
        io.submit_and_wait(usize::from(wait && !self.pending.is_empty()))?;
        let mut ready = Vec::new();
        for cqe in io.completion() {
            let pending = self
                .pending
                .remove(&cqe.user_data())
                .ok_or(io::ErrorKind::InvalidData)?;
            ready.push(Stored {
                request: cqe.user_data(),
                status: cqe.result(),
                result: cqe.big_cqe()[0],
                fixed_buffer: pending.fixed_buffer,
                fragments: pending.fragments,
            });
        }
        Ok(ready)
    }

    pub fn idle(&self) -> bool {
        self.pending.is_empty()
    }
}

impl Drop for Storage {
    fn drop(&mut self) {
        while !self.idle() {
            match self.progress(true) {
                Ok(ready) => drop(ready),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    continue;
                }
                Err(_) => {
                    // A kernel-owned request retains its receive references
                    // even when the completion channel becomes unavailable.
                    mem::forget(mem::take(&mut self.pending));
                    mem::forget(self.io.take());
                    return;
                }
            }
        }
        drop(self.io.take());
    }
}

fn register<T>(
    fd: i32,
    operation: u32,
    argument: &mut T,
    count: u32,
) -> io::Result<()> {
    let result = unsafe {
        libc::syscall(
            consts::SYS_IO_URING_REGISTER,
            fd,
            operation,
            argument as *mut T,
            count,
        )
    };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
