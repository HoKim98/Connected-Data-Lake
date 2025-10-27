mod buf_ring;
mod poll;
mod read;
mod recv_signal;
mod recv_signal_multishot;
mod send_signal;
mod socket_recv;

#[cfg(feature = "tracing")]
use std::time::Instant;
use std::{
    collections::{HashMap, VecDeque},
    fmt, hash, io, mem, slice,
    str::FromStr,
    sync::Arc,
    task::Waker,
};

use bitflags::bitflags;
use io_uring::{IoUring, Submitter, cqueue, squeue};

use crate::{
    dma::{
        DMATask, DMATaskId, DMATaskKind,
        io_uring::buf_ring::{
            BufPoolBuilder, BufRingItem, BufRingItemStream, BufStream, pool::PoolEntry,
        },
        poll::DMAPoll,
        task::TaskRef,
    },
    ops,
    seed::{NonZeroSeed, Seed},
};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Direction {
    Read,
    Write,
}

bitflags! {
    #[repr(transparent)]
    #[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
    struct OpFlags: u32 {
        // I/O
        const IO_READ   = 1 << 0;
        const IO_WRITE  = 0;
    }
}

#[derive(Copy, Clone, Debug)]
#[repr(C, align(8))]
struct UserData {
    flags: OpFlags,
    id: DMATaskId,
}

impl const From<UserData> for u64 {
    #[inline]
    fn from(value: UserData) -> Self {
        // SAFETY: Valid layout
        unsafe { mem::transmute(value) }
    }
}

impl const From<u64> for UserData {
    #[inline]
    fn from(value: u64) -> Self {
        // SAFETY: Valid layout
        unsafe { mem::transmute(value) }
    }
}

impl const PartialEq for UserData {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        u64::from(*self).eq(&u64::from(*other))
    }
}

impl Eq for UserData {}

impl hash::Hash for UserData {
    #[inline]
    fn hash<H: hash::Hasher>(&self, state: &mut H) {
        u64::from(*self).hash(state)
    }
}

impl UserData {
    #[inline]
    const fn is_none(self) -> bool {
        u64::from(self) == NonZeroSeed::<u64>::NONE
    }

    #[inline]
    const fn direction(&self) -> Direction {
        if self.flags.contains(OpFlags::IO_READ) {
            Direction::Read
        } else {
            Direction::Write
        }
    }
}

#[macro_export(local_inner_macros)]
macro_rules! pin_io_uring_fd {
    ( || $mod:ident :: $opcode:ident :: $fn:ident ( $($args:expr),* ) ) => {
        $mod::$opcode::$fn($($args),*)
    };
    ( |$var:ident| $mod:ident :: $opcode:ident :: $fn:ident ( $($args:expr),* ) ) => {
        match $var {
            $crate::fd::AnyFd::IoUring($var) => pin_io_uring_fd!(|| $mod::$opcode::$fn($($args),*)),
            $crate::fd::AnyFd::Raw(ref $var) => {
                let $var = ::io_uring::types::Fd(::std::os::fd::AsRawFd::as_raw_fd($var));
                pin_io_uring_fd!(|| $mod::$opcode::$fn($($args),*))
            },
        }
    };
    ( |$var:ident, $($vars:ident),*| $mod:ident :: $opcode:ident :: $fn:ident ( $($args:expr),* ) ) => {
        match $var {
            $crate::fd::AnyFd::IoUring($var) => pin_io_uring_fd!(|$($vars),*| $mod::$opcode::$fn($($args),*)),
            $crate::fd::AnyFd::Raw(ref $var) => {
                let $var = ::io_uring::types::Fd(::std::os::fd::AsRawFd::as_raw_fd($var));
                pin_io_uring_fd!(|$($vars),*| $mod::$opcode::$fn($($args),*))
            },
        }
    };
}

macro_rules! define_opcode {
    (
        $(
            fn $mod:ident() {
                type Op = $op:ident;
            }
        )*
    ) => {
        $(
            mod $mod;
        )*

        #[derive(Debug)]
        enum Context<'a> {
            $(
                $op(self::$mod::Context<'a>),
            )*
        }

        impl<'a> Context<'a> {
            fn new(queue: &mut Queue, op: ops::OpCode<'a>) -> Option<Self> {
                match op {
                    $(
                        ops::OpCode::$op(op) => self::$mod::Context::new(queue, op).map(Self::$op),
                    )*
                }
            }

            #[cfg(feature = "tracing")]
            const fn kind(&self) -> &'static str {
                match self {
                    $(
                        Self::$op(_) => stringify!($mod),
                    )*
                }
            }

            fn poll(
                &mut self,
                queue: &mut Queue,
                entry: cqueue::Entry,
            ) -> DMAPoll {
                match self {
                    $(
                        Self::$op(ctx) => ctx.poll(queue, entry),
                    )*
                }
            }
        }
    };
}

define_opcode! {
    fn close() {
        type Op = Close;
    }

    fn copy() {
        type Op = Copy;
    }

    fn copy_stream() {
        type Op = CopyStream;
    }

    fn fsync() {
        type Op = Fsync;
    }

    fn ftruncate() {
        type Op = Ftruncate;
    }

    fn mkdir() {
        type Op = Mkdir;
    }

    fn open_file() {
        type Op = OpenFile;
    }

    fn open_file_with_statx() {
        type Op = OpenFileWithStatx;
    }

    fn read_dir() {
        type Op = ReadDir;
    }

    fn read_bytes() {
        type Op = ReadBytes;
    }

    fn read_paged() {
        type Op = ReadPaged;
    }

    fn read_vec() {
        type Op = ReadVec;
    }

    fn recv_user_signal() {
        type Op = RecvUserSignal;
    }

    fn recv_user_signal_multishot() {
        type Op = RecvUserSignalMultishot;
    }

    fn recv_process_signal() {
        type Op = RecvProcessSignal;
    }

    fn recv_worker_signal() {
        type Op = RecvWorkerSignal;
    }

    fn rename() {
        type Op = Rename;
    }

    fn send_user_signal() {
        type Op = SendUserSignal;
    }

    fn sleep() {
        type Op = Sleep;
    }

    fn socket_accept() {
        type Op = SocketAccept;
    }

    fn socket_accept_multishot() {
        type Op = SocketAcceptMultishot;
    }

    fn socket_bind_tcp() {
        type Op = SocketBindTcp;
    }

    fn socket_connect_tcp() {
        type Op = SocketConnectTcp;
    }

    fn socket_listen() {
        type Op = SocketListen;
    }

    fn socket_recv_bytes() {
        type Op = SocketRecvBytes;
    }

    fn socket_recv_paged() {
        type Op = SocketRecvPaged;
    }

    fn socket_recv_vec() {
        type Op = SocketRecvVec;
    }

    fn socket_send() {
        type Op = SocketSend;
    }

    fn socket_shutdown() {
        type Op = SocketShutdown;
    }

    fn statx() {
        type Op = Statx;
    }

    fn unlink() {
        type Op = Unlink;
    }

    fn write() {
        type Op = Write;
    }
}

struct Queue<'a, 'b> {
    buf: &'b mut IoUringDMABuffer,
    id: DMATaskId,
    #[cfg(debug_assertions)]
    is_dirty: bool,
    submitter: &'b Submitter<'a>,
}

impl<'a, 'b> Queue<'a, 'b> {
    #[inline]
    fn new(buf: &'b mut IoUringDMABuffer, submitter: &'b Submitter<'a>, id: DMATaskId) -> Self {
        Self {
            buf,
            id,
            #[cfg(debug_assertions)]
            is_dirty: false,
            submitter,
        }
    }

    /// Create a new buffer pool builder.
    ///
    #[inline]
    const fn buf_ring(&mut self) -> BufPoolBuilder<'_> {
        #[cfg(debug_assertions)]
        {
            self.is_dirty = true;
        }
        BufPoolBuilder::new(&mut self.buf.buf_ring, self.submitter)
    }

    /// Get or create an static (prebuilt) R/O buffer stream.
    ///
    #[inline]
    fn buf_ring_read_typed_stream<'c, T, S>(
        &mut self,
        ret: &'c mut S,
    ) -> Option<BufStream<'c, T, S>>
    where
        S: BufRingItemStream<T>,
        T: BufRingItem,
    {
        // Fetch a buffer pool
        match self.buf.buf_ring.get_or_insert_reader::<T>(self.submitter) {
            Ok(reader) => Some(reader.get().clone().into_stream(ret)),
            Err(error) => {
                // Store the error.
                let result = Err(error);
                ret.push_back(Some(result));
                None
            }
        }
    }

    /// Create an empty R/O buffer stream.
    ///
    #[inline]
    fn buf_ring_read_stream<'c, T, S>(
        &mut self,
        capacity: u16,
        ret: &'c mut S,
    ) -> Option<BufStream<'c, T, S>>
    where
        S: BufRingItemStream<T>,
        T: 'static,
    {
        match self.buf_ring().build_reader_with_capacity::<T>(capacity) {
            Ok(reader) => Some(reader.into_stream(ret)),
            Err(error) => {
                // Store the error.
                let result = Err(error);
                ret.push_back(Some(result));
                None
            }
        }
    }

    /// Get or create a static (prebuilt) R/W buffer.
    ///
    #[allow(dead_code, reason = "To be used by: Buffered I/O")]
    #[inline]
    fn buf_ring_write_static<T>(&mut self, mut item: T) -> io::Result<PoolEntry>
    where
        T: BufRingItem,
    {
        // Fetch a buffer pool
        let mut pool = self
            .buf
            .buf_ring
            .get_or_insert_writer::<T>(self.submitter)?;

        // Enqueue the item
        Ok(unsafe {
            let ptr = (&mut item as *mut T).cast();
            let len = size_of::<T>();
            let buf = slice::from_raw_parts_mut(ptr, len);
            mem::forget(item);
            pool.get_mut().push_back(buf)
        })
    }

    /// Return a netdev hw rx queue ID if set.
    ///
    const fn ifq(&self) -> Option<u32> {
        self.buf.ifq
    }

    /// Push a sqe into the ring.
    ///
    #[inline]
    fn push(&mut self, entry: squeue::Entry) {
        let flags = OpFlags::empty();
        self.push_with_flags(entry, flags)
    }

    /// Push a sqe into the ring with direction.
    ///
    #[inline]
    fn push_with_direction(&mut self, entry: squeue::Entry, direction: Direction) {
        let flags = match direction {
            Direction::Read => OpFlags::IO_READ,
            Direction::Write => OpFlags::IO_WRITE,
        };
        self.push_with_flags(entry, flags)
    }

    /// Push a sqe into the ring with flags.
    ///
    fn push_with_flags(&mut self, entry: squeue::Entry, flags: OpFlags) {
        #[cfg(debug_assertions)]
        {
            self.is_dirty = true;
        }

        let user_data = UserData { flags, id: self.id };
        let entry = entry.user_data(user_data.into());

        // Submit a job
        {
            let sq = &mut self.buf.sq;
            sq.push_back(entry)
        }
    }
}

#[derive(Debug)]
struct State<'a> {
    ctx: Context<'a>,
    kind: DMATaskKind,
    task: TaskRef<'a>,
    waker: Waker,
}

impl<'a> State<'a> {
    fn new(
        kind: DMATaskKind,
        task: TaskRef<'a>,
        waker: Waker,
        queue: &mut Queue,
        op: ops::OpCode<'a>,
    ) -> Option<Self> {
        Some(State {
            ctx: Context::new(queue, op)?,
            kind,
            task,
            waker,
        })
    }

    #[inline]
    fn poll(&mut self, queue: &mut Queue, entry: cqueue::Entry) -> DMAPoll {
        self.ctx.poll(queue, entry)
    }
}

#[derive(Copy, Clone)]
pub enum IoUringPoll {
    Io,
    Sq,
}

impl fmt::Debug for IoUringPoll {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for IoUringPoll {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Io => "io",
            Self::Sq => "sq",
        };
        s.fmt(f)
    }
}

impl FromStr for IoUringPoll {
    type Err = io::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "io" => Ok(Self::Io),
            "sq" => Ok(Self::Sq),
            s => {
                let kind = io::ErrorKind::InvalidInput;
                let error = format!("Unknown io-uring polling method: {s}");
                Err(io::Error::new(kind, error))
            }
        }
    }
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
pub struct IoUringDMABuilder {
    /// Whether to poll io_uring without blocking
    #[cfg_attr(
        feature = "clap",
        arg(long = "io-uring-busy-poll", env = "IO_URING_BUSY_POLL")
    )]
    busy_poll: bool,

    /// A maximal capacity of io_uring
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "io-uring-capacity",
            env = "IO_URING_CAPACITY",
            value_name = "COUNT",
            default_value_t = Self::default_capacity(),
        )
    )]
    capacity: u32,

    /// A maximal number of registered files
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "io-uring-files",
            env = "IO_URING_FILES",
            value_name = "COUNT",
            default_value_t = Self::default_files(),
        )
    )]
    files: u32,

    /// Polling mode of io_uring
    #[cfg_attr(feature = "clap", arg(long = "io-uring-poll", env = "IO_URING_POLL"))]
    poll: Option<IoUringPoll>,

    /// A maximal polling time of sq thread
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "io-uring-poll-sq-idle",
            env = "IO_URING_POLL_SQ_IDLE",
            value_name = "MS",
            default_value_t = Self::default_sqpoll_idle(),
        )
    )]
    sqpoll_idle: u32,
}

impl Default for IoUringDMABuilder {
    fn default() -> Self {
        Self {
            busy_poll: false,
            capacity: Self::default_capacity(),
            files: Self::default_files(),
            poll: None,
            sqpoll_idle: Self::default_sqpoll_idle(),
        }
    }
}

impl IoUringDMABuilder {
    const fn default_capacity() -> u32 {
        128
    }

    const fn default_files() -> u32 {
        256
    }

    const fn default_sqpoll_idle() -> u32 {
        2_000
    }

    /// Return the maximal capacity.
    ///
    #[inline]
    pub const fn get_capacity(&self) -> u32 {
        self.capacity
    }

    /// Enable the iopoll mode.
    ///
    #[inline]
    pub const fn iopoll(mut self) -> Self {
        self.poll = Some(IoUringPoll::Io);
        self
    }

    /// Set the maximal capacity.
    ///
    #[inline]
    pub const fn set_capacity(mut self, capacity: u32) -> Self {
        self.capacity = capacity;
        self
    }

    /// Set the maximal sqpoll idle time as milliseconds.
    /// It also enables the sqpoll mode.
    ///
    #[inline]
    pub const fn sqpoll_idle(mut self, idle: u32) -> Self {
        self.poll = Some(IoUringPoll::Sq);
        self.sqpoll_idle = idle;
        self
    }

    fn build_ring(&self) -> io::Result<IoUring> {
        let &Self {
            busy_poll: _,
            capacity,
            files,
            poll,
            sqpoll_idle,
        } = self;

        let mut builder = IoUring::builder();
        match poll {
            Some(IoUringPoll::Io) => {
                builder.setup_iopoll();
            }
            Some(IoUringPoll::Sq) => {
                builder.setup_sqpoll(sqpoll_idle);
            }
            None => {
                builder.setup_coop_taskrun();
                builder.setup_taskrun_flag();
            }
        }

        // Create a new ring
        let ring = builder
            .dontfork()
            .setup_single_issuer()
            // .setup_submit_all()
            .build(capacity as _)?;

        // Register an empty file table
        let submitter = ring.submitter();
        if files > 0 {
            submitter.register_files_sparse(files)?;
        }

        // Complete building a ring
        Ok(ring)
    }

    fn build_ring_buffer(&self) -> io::Result<IoUringDMABuffer> {
        // TODO: buf_ring 성능 테스트 통과
        // TODO: I/O 연산은 거의 모두 buf_ring[mmap] 와 같은 재활용가능한 **Buffer Pool**로 재구현

        // Register a netdev hw rx queue if set
        // TODO: 별도 mod로 분리 (netdev/mod.rs)
        // let ifname = "lo";
        // if let Ok(ifname) = CString::from_str(ifname) {
        //     let if_idx = {
        //         let ret = unsafe { ::libc::if_nametoindex(ifname.as_ptr()) };
        //         if ret < 0 {
        //             let error = io::Error::last_os_error();
        //             return Err(error);
        //         }
        //         ret
        //     };
        //     dbg!(&if_idx);
        //     let reg = types::io_uring_zcrx_ifq_reg {
        //         if_idx,
        //         if_rxq: 0,
        //         rq_entries: todo!(),
        //         area_ptr: todo!(),
        //         region_ptr: todo!(),
        //         ..Default::default()
        //     };
        //     ring.submitter().register_ifq(&reg)?
        // }

        // Build a buffer
        Ok(IoUringDMABuffer {
            buf_ring: Default::default(),
            ifq: None,
            sq: Default::default(),
        })
    }

    pub fn build(self) -> io::Result<IoUringDMA> {
        // Build an `io_uring`
        let ring = self.build_ring()?;

        // Build a thread-local buffer pool
        let buf = self.build_ring_buffer()?;

        Ok(IoUringDMA {
            buf,
            builder: self,
            context: mem::MaybeUninit::uninit(),
            ring,
            seed: NonZeroSeed::default(),
            states: HashMap::default(),
            tasks: HashMap::default(),
            tick: 0,
        })
    }
}

impl super::DMABuilder for IoUringDMABuilder {
    fn build(&self) -> io::Result<super::DynDMA> {
        Self::build(self.clone()).map(|dma| Box::new(dma) as super::DynDMA)
    }

    #[inline]
    fn kind(&self) -> super::DMAKind {
        super::DMAKind::IoUring
    }
}

#[derive(Debug)]
struct Task {
    futures: usize,
    streams: usize,
    tick: u32,
    waker: Waker,
}

struct IoUringDMABuffer {
    buf_ring: self::buf_ring::State,
    ifq: Option<u32>,
    sq: VecDeque<squeue::Entry>,
}

pub struct IoUringDMA {
    buf: IoUringDMABuffer,
    builder: IoUringDMABuilder,
    context: mem::MaybeUninit<TaskRef<'static>>,
    ring: IoUring,
    seed: NonZeroSeed<DMATaskId>,
    states: HashMap<DMATaskId, State<'static>>,
    tasks: HashMap<TaskRef<'static>, Task>,
    tick: u32,
}

impl IoUringDMA {
    fn generate_id(&mut self) -> DMATaskId {
        loop {
            let seed = self.seed.generate();
            if !self.states.contains_key(&seed) {
                break seed;
            }
        }
    }
}

impl super::DMAFallback for IoUringDMA {
    type Builder = IoUringDMABuilder;
}

impl super::DMA for IoUringDMA {
    fn abort(&mut self, wakers: &mut Vec<Waker>) {
        // Drop the current ring -> abort all ongoing jobs
        self.ring = self
            .builder
            .build_ring()
            .expect("Cannot re-create an io-uring");

        // Return the aborted tasks
        wakers.reserve(self.states.len());
        for State { waker, .. } in self.states.drain().map(|(_, waker)| waker) {
            if TaskRef::is(&waker) {
                wakers.push(waker)
            } else {
                waker.wake()
            }
        }

        // Cleanup states
        self.states.clear();
    }

    #[inline]
    fn builder(&self) -> super::DynDMABuilder {
        Arc::new(self.builder.clone())
    }

    fn cancel(&mut self, task: DMATask) -> io::Result<()> {
        // Cleanup the data
        let DMATask { id } = task;
        let State {
            ctx,
            kind,
            task,
            waker,
        } = match self.states.remove(&id) {
            Some(state) => state,
            None => return Ok(()),
        };
        drop(ctx);

        // Wake up the task
        waker.wake();

        // Cleanup the task
        let remaining = unsafe { self.tasks.get_mut(&task).unwrap_unchecked() };
        match kind {
            DMATaskKind::Future => remaining.futures -= 1,
            DMATaskKind::Stream => remaining.streams -= 1,
        };
        if remaining.futures == 0 && remaining.streams == 0 {
            unsafe { self.tasks.remove(&task).unwrap_unchecked() };
        }
        Ok(())
    }

    #[inline]
    fn enter(&mut self, task: TaskRef) {
        // SAFETY: The lifetime is bound to the executor.
        self.context = unsafe {
            type Src<'a> = mem::MaybeUninit<TaskRef<'a>>;
            type Dst = mem::MaybeUninit<TaskRef<'static>>;
            mem::transmute::<Src, Dst>(mem::MaybeUninit::new(task))
        };
    }

    #[inline]
    fn exit(&mut self) -> bool {
        // SAFETY: The task has been entered.
        let task = unsafe { self.context.assume_init_ref() };
        self.tasks.contains_key(task)
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.states.is_empty()
    }

    #[inline]
    fn kind(&self) -> super::DMAKind {
        super::DMAKind::IoUring
    }

    fn poll(&mut self, wakers: &mut VecDeque<Waker>, force: bool) -> io::Result<()> {
        // Do nothing if the tasks are empty
        if self.states.is_empty() {
            return Ok(());
        }

        // Collect DMA init stats
        #[cfg(feature = "tracing")]
        let instant = {
            ::tracing::trace!("[DMA] enter: io_uring");
            Instant::now()
        };

        // Start polling
        let mut more = true;
        #[cfg(feature = "tracing")]
        let mut total_sqes = 0;
        #[cfg(feature = "tracing")]
        let mut total_cqes = 0;
        for _ in 0..2 {
            // Fetch the ring
            let (submitter, mut sq, cq) = self.ring.split();

            // Collect stats
            let num_cqes = cq.len();
            #[cfg(feature = "tracing")]
            {
                total_cqes += num_cqes;
            }

            // Submit jobs
            let needs_fill = !self.buf.sq.is_empty();
            let to_submit = if needs_fill {
                let capacity = sq.capacity();
                let filled = sq.len();
                if filled < capacity {
                    let len = (capacity - filled).min(self.buf.sq.len());
                    let drained: Vec<_> = self.buf.sq.drain(..len).collect();
                    // SAFETY: entries is valid, states are stored, and size is checked
                    unsafe { sq.push_multiple(&drained).unwrap_unchecked() };
                    sq.sync();
                    len as _
                } else {
                    0
                }
            } else {
                0
            };

            // Wait jobs
            let must_block = sq.is_full();
            let block = must_block || !self.builder.busy_poll && force && more;
            let num_sqes = {
                pub const IORING_ENTER_GETEVENTS: u32 = 1;

                unsafe {
                    let min_complete = if block { 1 } else { 0 };
                    let flag = if !self.builder.busy_poll || must_block {
                        IORING_ENTER_GETEVENTS
                    } else {
                        0
                    };
                    let arg: Option<&::libc::sigset_t> = None; // No signal handling
                    submitter.enter(to_submit, min_complete, flag, arg)?
                }
            };
            #[cfg(feature = "tracing")]
            {
                total_sqes += num_sqes;
            }
            drop(sq);

            // Pop cqes
            for entry in cq {
                // Parse user data
                let user_data = UserData::from(entry.user_data());
                if user_data.is_none() {
                    continue;
                }
                let id = user_data.id;

                let state = match self.states.get_mut(&id) {
                    Some(state) => state,
                    None => continue, // already completed
                };

                // Handle the result
                let mut queue = Queue::new(&mut self.buf, &submitter, id);
                let poll = state.poll(&mut queue, entry);

                match poll {
                    DMAPoll::Pending => {
                        // Complete the queue
                        {
                            #[cfg(debug_assertions)]
                            debug_assert!(queue.is_dirty);
                        }
                    }
                    DMAPoll::Skip => {
                        // Complete the queue
                        {
                            #[cfg(debug_assertions)]
                            debug_assert!(!queue.is_dirty);
                        }
                    }
                    DMAPoll::Yield => {
                        // Get the data
                        let State { kind, waker, .. } = state;

                        match *kind {
                            DMATaskKind::Future => continue, // just wait the next cqe
                            DMATaskKind::Stream => {
                                // Wake up the task
                                waker.wake_by_ref();

                                // Requeue the task
                                wakers.push_back(waker.clone());
                            }
                        }
                    }
                    DMAPoll::Ready => {
                        // Complete the queue
                        {
                            #[cfg(debug_assertions)]
                            debug_assert!(!queue.is_dirty);
                        }

                        // Cleanup the data
                        let State {
                            ctx,
                            kind,
                            task,
                            waker,
                        } = unsafe { self.states.remove(&id).unwrap_unchecked() };

                        // Show about the context
                        #[cfg(feature = "tracing")]
                        {
                            let kind = ctx.kind();
                            ::tracing::trace!("[DMA] ready: {kind:?}")
                        }
                        drop(ctx);

                        // Wake up the task
                        waker.wake();

                        // Requeue the task
                        let remaining = unsafe { self.tasks.get_mut(&task).unwrap_unchecked() };
                        match kind {
                            DMATaskKind::Future => remaining.futures -= 1,
                            DMATaskKind::Stream => remaining.streams -= 1,
                        };
                        if remaining.futures == 0 && remaining.streams == 0 {
                            let remaining = unsafe { self.tasks.remove(&task).unwrap_unchecked() };
                            if remaining.tick != self.tick {
                                wakers.push_back(remaining.waker);
                            }
                        } else if remaining.tick != self.tick {
                            remaining.tick = self.tick;
                            wakers.push_back(remaining.waker.clone());
                        }
                    }
                }
            }

            // Increase the tick
            self.tick = self.tick.wrapping_add(1);

            // Stop polling if there's no more sqes to submit
            if num_sqes == 0 && (!force || num_cqes > 0) {
                break;
            }

            // Update the state
            more = false;
        }
        #[cfg(feature = "tracing")]
        {
            let elapsed = instant.elapsed();
            ::tracing::trace!(
                "DMA Exit: io_uring: {total_sqes} sq(s), {total_cqes} cq(s), force={force}, {elapsed:?}"
            );
        }
        Ok(())
    }

    fn request(&mut self, waker: Waker, opcode: ops::OpCode) -> io::Result<Option<DMATask>> {
        let kind = opcode.kind();
        let id = self.generate_id();

        // SAFETY: The opcode lifetime is bound to the waker
        let op: ops::OpCode<'static> = unsafe { mem::transmute(opcode) };
        {
            // SAFETY: The task has been entered.
            let task = unsafe { self.context.assume_init() };

            // Create a new task state
            let submitter = self.ring.submitter();
            let mut queue = Queue::new(&mut self.buf, &submitter, id);
            let state = State::new(kind, task, waker, &mut queue, op);

            // Handle the inlined opeations (e.g. blocking I/O)
            let state = match state {
                Some(state) => state,
                None => {
                    // Show about the context
                    #[cfg(feature = "tracing")]
                    ::tracing::trace!("[DMA] request: (inlined)");

                    // Complete inlined operations
                    return Ok(None);
                }
            };

            // Complete the queue
            {
                #[cfg(debug_assertions)]
                debug_assert!(queue.is_dirty);
            }

            // Show about the context
            #[cfg(feature = "tracing")]
            {
                let kind = state.ctx.kind();
                ::tracing::trace!("[DMA] request: {kind:?}");
            }

            // Register the task
            self.states.insert(id, state);
            let task = self.tasks.entry(task).or_insert_with(|| Task {
                futures: 0,
                streams: 0,
                tick: self.tick,
                waker: task.to_waker(),
            });
            match kind {
                DMATaskKind::Future => task.futures += 1,
                DMATaskKind::Stream => task.streams += 1,
            }
        }
        Ok(Some(DMATask { id }))
    }
}
