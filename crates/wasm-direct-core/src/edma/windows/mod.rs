extern crate alloc;

#[cfg_attr(not(feature = "builtins-full"), allow(dead_code))]
mod io;
mod iocp;

#[cfg(feature = "clap")]
use alloc::string::String;
use alloc::{
    boxed::Box,
    collections::{BTreeSet, VecDeque},
};
use core::{
    cell::UnsafeCell,
    fmt,
    pin::Pin,
    ptr,
    task::{Context, Poll},
};

use futures::Stream;
use slab::Slab;
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
        RtlNtStatusToDosError, WAIT_TIMEOUT,
    },
    System::IO::{
        CancelIoEx, CreateIoCompletionPort, GetQueuedCompletionStatus,
        GetQueuedCompletionStatusEx, OVERLAPPED_ENTRY,
        PostQueuedCompletionStatus,
    },
};

#[cfg(feature = "builtins-socket")]
use crate::edma::result::IntoReturn;
use crate::{
    error::bail,
    link_builtins,
    primitive::{Primitive, ShortPrimitive, U64Primitive},
    result::Result,
    runtime::{WorkHandle, WorkId, WorkModule},
};

use self::iocp::{Entry, Operation};

#[thread_local]
static ID: UnsafeCell<WorkId> = Default::default();

#[thread_local]
static SQUEUE: LocalSubmissionQueueGuard = Default::default();

#[derive(Debug)]
enum IocpStore<T> {
    OneShot(Option<T>),
    MultiShot(VecDeque<T>),
}

impl<T> IocpStore<T> {
    #[inline]
    fn new(multishot: bool) -> Self {
        if multishot {
            Self::MultiShot(Default::default())
        } else {
            Self::OneShot(Default::default())
        }
    }

    #[inline]
    fn pop_front(&mut self) -> Option<T> {
        match self {
            Self::OneShot(store) => store.take(),
            Self::MultiShot(store) => store.pop_front(),
        }
    }

    #[inline]
    fn push_back(&mut self, value: T) {
        match self {
            Self::OneShot(store) => *store = Some(value),
            Self::MultiShot(store) => store.push_back(value),
        }
    }
}

#[derive(Debug)]
struct IocpTask {
    work_id: WorkId,
    ret: IocpStore<Result<i32>>,
    entry: Box<Entry>,
    submitted: bool,
    aborted: bool,
}

#[derive(Debug)]
#[derive_const(Default)]
struct LocalSubmissionQueueGuard(UnsafeCell<Option<LocalSubmissionQueue>>);

impl LocalSubmissionQueueGuard {
    #[inline]
    fn destroy(&self) {
        // SAFETY: The queue is not thread-safe, thus not shared across threads.
        let sq = unsafe { self.0.as_mut_unchecked() };
        debug_assert!(sq.is_some(), "cannot call over another `IOCP runtime`");

        if let Some(sq) = sq {
            sq.shutdown();
        }
        if let Some(sq) = sq.take() {
            unsafe { CloseHandle(sq.rt) };
        }
    }

    #[inline]
    fn init(&self, rt: HANDLE, capacity: usize) {
        // SAFETY: The queue is not thread-safe, thus not shared across threads.
        let sq = unsafe { self.0.as_mut_unchecked() };
        debug_assert!(sq.is_none(), "cannot call outside of `IOCP runtime`");

        *sq = Some(LocalSubmissionQueue {
            rt,
            num_running: 0,
            queue: VecDeque::with_capacity(capacity),
            tasks: Slab::with_capacity(capacity),
            entries: alloc::vec::Vec::with_capacity(capacity),
            timers: BTreeSet::default(),
            ready: Box::new(core::sync::atomic::AtomicBool::new(false)),
        });
    }

    #[inline]
    fn with<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut LocalSubmissionQueue) -> R,
        R: 'static,
    {
        // SAFETY: The queue is not thread-safe, thus not shared across threads.
        let sq = unsafe { self.0.as_mut_unchecked() };

        // This function should be called while entered.
        match sq {
            Some(sq) => f(sq),
            None => panic!("cannot call outside of `IOCP runtime`"),
        }
    }
}

#[derive(Debug)]
struct LocalSubmissionQueue {
    num_running: usize,
    rt: HANDLE,
    queue: VecDeque<u64>,
    tasks: Slab<IocpTask>,
    entries: alloc::vec::Vec<Box<Entry>>,
    timers: BTreeSet<(u64, u64)>,
    ready: Box<core::sync::atomic::AtomicBool>,
}

impl LocalSubmissionQueue {
    #[cfg_attr(feature = "tracing-debug", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(self),
    ))]
    fn complete(&mut self, key: u64, ret: Result<i32>) {
        // Get
        let key = key.to_usize();
        let task = match self.tasks.get_mut(key) {
            Some(task) => task,
            None => return,
        };

        // Abort
        if task.aborted {
            self.num_running -= 1;
            self.tasks.remove(key);
            return;
        }

        // Store
        task.ret.push_back(ret);

        // Wake
        if task.submitted
            || matches!(task.entry.operation, Operation::Timeout(_))
        {
            task.work_id.wake();
        }

        // Decrease the counter
        self.num_running -= 1;
    }

    #[cfg_attr(feature = "tracing-debug", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(self),
    ))]
    #[inline]
    fn drain(&mut self) {
        while let Some(key) = self.queue.pop_front() {
            let task = match self.tasks.get_mut(key.to_usize()) {
                Some(task) => task,
                None => continue,
            };
            if matches!(task.entry.operation, Operation::Timeout(_)) {
                continue;
            }
            if let Some(fd @ 0..=2) = task.entry.fd {
                let mut bytes = 0;
                // SAFETY: The borrowed buffer stays valid until the synchronous
                // console call returns.
                let ret = unsafe {
                    match task.entry.operation {
                        Operation::Read => {
                            windows_sys::Win32::Storage::FileSystem::ReadFile(
                                iocp::handle(fd),
                                task.entry.dst,
                                task.entry.len,
                                &mut bytes,
                                ptr::null_mut(),
                            )
                        }
                        Operation::Write => {
                            windows_sys::Win32::Storage::FileSystem::WriteFile(
                                iocp::handle(fd),
                                task.entry.dst,
                                task.entry.len,
                                &mut bytes,
                                ptr::null_mut(),
                            )
                        }
                        _ => 0,
                    }
                };
                let ret = if ret == 0 {
                    Err(iocp::last_error())
                } else {
                    Ok(bytes.cast_signed())
                };
                self.complete(key, ret);
                continue;
            }
            match task.entry.submit() {
                Ok(None) => task.submitted = true,
                Ok(Some(ret)) => self.complete(key, Ok(ret)),
                Err(error) => self.complete(key, Err(error)),
            }
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.num_running == 0
    }

    #[cfg_attr(feature = "tracing-debug", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(self),
    ))]
    #[inline]
    fn poll(&mut self, key: u64) -> Poll<Result<i32>> {
        // get
        let key = key.to_usize();
        let task = match self.tasks.get_mut(key) {
            Some(task) => task,
            None => {
                return Poll::Ready(Err(
                    crate::error::ErrorKind::NotFound.into()
                ));
            }
        };

        // validate
        let ret = match task.ret.pop_front() {
            Some(ret) => ret,
            None => return Poll::Pending,
        };

        // drop
        let mut task = self.tasks.remove(key);
        let ret = ret.and_then(|ret| task.entry.complete(ret));
        task.entry.reset();
        self.entries.push(task.entry);

        // return
        Poll::Ready(ret)
    }

    #[cfg_attr(feature = "tracing-debug", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(self),
    ))]
    #[inline]
    fn submit(
        &mut self,
        entry: Entry,
        multishot: bool,
    ) -> (u64, Poll<Result<i32>>) {
        // register a task
        let mut entry = match self.entries.pop() {
            Some(mut stored) => {
                *stored = entry;
                stored
            }
            None => Box::new(entry),
        };
        let key = self.tasks.vacant_key().to_u64();
        entry.key = key;
        entry.port = self.rt.addr();
        entry.ready = core::ptr::from_ref(&*self.ready);
        let submitted = if !matches!(entry.operation, Operation::Timeout(_))
            && !matches!(entry.fd, Some(0..=2))
        {
            match entry.submit() {
                Ok(None) => true,
                ret => {
                    let ret = ret.and_then(|ret| entry.complete(ret.unwrap()));
                    entry.reset();
                    self.entries.push(entry);
                    return (key, Poll::Ready(ret));
                }
            }
        } else {
            false
        };
        let work_id = WorkId::current();
        let task = IocpTask {
            work_id,
            ret: IocpStore::new(multishot),
            entry,
            submitted,
            aborted: false,
        };
        let inserted = self.tasks.insert(task).to_u64();
        debug_assert_eq!(key, inserted);
        if let Operation::Timeout(deadline) =
            self.tasks[key.to_usize()].entry.operation
        {
            self.timers.insert((deadline, key));
        }

        // enqueue
        if !submitted {
            self.queue.push_back(key);
        }

        // increase the counter
        self.num_running += 1;

        // Submit
        if !submitted {
            self.drain();
        }

        // start polling
        let task = &self.tasks[key.to_usize()];
        if task.submitted
            || matches!(task.entry.operation, Operation::Timeout(_))
        {
            // SAFETY: This function is always safe even if the ID is invalid.
            unsafe { ID.as_ref_unchecked().wake() };
        }

        // return
        (key, Poll::Pending)
    }

    #[inline]
    fn submit_abort(&mut self, key: u64) {
        let task = match self.tasks.get_mut(key.to_usize()) {
            Some(task) => task,
            None => return,
        };
        if let Operation::Timeout(deadline) = task.entry.operation {
            self.timers.remove(&(deadline, key));
        }
        if task.ret.pop_front().is_some() {
            self.tasks.remove(key.to_usize());
        } else if task.submitted {
            task.aborted = true;
            // SAFETY: Submitted entries remain pinned until native cancellation
            // completes.
            unsafe {
                CancelIoEx(
                    iocp::handle(task.entry.fd.unwrap()),
                    task.entry.overlapped.get(),
                )
            };
        } else {
            self.num_running -= 1;
            self.queue.retain(|queued| *queued != key);
            self.tasks.remove(key.to_usize());
        }
    }

    fn wait(&mut self, want: usize) {
        let running = self.num_running;
        while let Some(&(deadline, key)) = self.timers.first() {
            if deadline > iocp::now() {
                break;
            }
            self.timers.pop_first();
            self.complete(key, Ok(0));
        }
        let timeout = if want == 0 || self.is_empty() {
            0
        } else {
            self.timers
                .first()
                .map(|&(deadline, _)| {
                    deadline
                        .saturating_sub(iocp::now())
                        .div_ceil(1_000_000)
                        .min(u64::from(u32::MAX - 1))
                        .try_to_u32()
                        .unwrap()
                })
                .unwrap_or(u32::MAX)
        };
        if self.is_empty() {
            return;
        }
        let direct = iocp::direct();
        let native = direct.is_some();
        if native
            && self
                .ready
                .swap(false, core::sync::atomic::Ordering::Acquire)
        {
            self.poll_port(self.rt, 0, false);
        }
        let port = if native {
            iocp::port().unwrap()
        } else {
            self.rt
        };
        // A completion inside this wait has woken its task, which runs first.
        let timeout = if self.is_empty() || self.num_running < running {
            0
        } else {
            timeout
        };
        self.poll_port(port, timeout, native);
        drop(direct);
        while let Some(&(deadline, key)) = self.timers.first() {
            if deadline > iocp::now() {
                break;
            }
            self.timers.pop_first();
            self.complete(key, Ok(0));
        }
    }

    #[inline]
    fn poll_port(&mut self, port: HANDLE, timeout: u32, native: bool) {
        if self.num_running.saturating_sub(self.timers.len()) <= 8 {
            return self.poll_single(port, timeout, native);
        }
        let mut timeout = timeout;
        loop {
            let mut entries =
                [core::mem::MaybeUninit::<OVERLAPPED_ENTRY>::uninit(); 128];
            let mut removed = 0;
            let ret = unsafe {
                GetQueuedCompletionStatusEx(
                    port,
                    entries.as_mut_ptr().cast(),
                    entries.len().try_to_u32().unwrap(),
                    &mut removed,
                    timeout,
                    0,
                )
            };
            if ret == 0 {
                if unsafe { GetLastError() } != WAIT_TIMEOUT {
                    crate::tracing::warn!("{}", iocp::last_error());
                }
                break;
            }
            for packet in &entries[..removed.to_usize()] {
                let packet = unsafe { packet.assume_init_ref() };
                let overlapped = packet.lpOverlapped;
                if overlapped.is_null() {
                    continue;
                }
                let entry = unsafe { &*overlapped.cast::<Entry>() };
                let key = entry.key;
                let ret = if native {
                    if packet.Internal == 0 {
                        packet.dwNumberOfBytesTransferred.cast_signed()
                    } else {
                        let status = (packet.Internal & u32::MAX.to_usize())
                            .try_to_u32()
                            .unwrap()
                            .cast_signed();
                        -(unsafe { RtlNtStatusToDosError(status) }
                            .cast_signed())
                    }
                } else {
                    entry.ret.load(core::sync::atomic::Ordering::Acquire)
                };
                if entry.port == self.rt.addr() {
                    self.complete(key, Ok(ret));
                } else {
                    entry.ret.store(ret, core::sync::atomic::Ordering::Release);
                    unsafe { &*entry.ready }
                        .store(true, core::sync::atomic::Ordering::Release);
                    unsafe {
                        PostQueuedCompletionStatus(
                            ptr::without_provenance_mut(entry.port),
                            packet.dwNumberOfBytesTransferred,
                            0,
                            overlapped,
                        )
                    };
                }
            }
            if self.is_empty() || removed.to_usize() < entries.len() {
                break;
            }
            timeout = 0;
        }
    }

    #[inline]
    fn poll_single(&mut self, port: HANDLE, timeout: u32, native: bool) {
        let mut timeout = timeout;
        let mut budget =
            self.num_running.saturating_sub(self.timers.len()).max(1);
        // A null packet only wakes this thread: it never spends the budget,
        // or a wake-up left on the local port ahead of a forwarded completion
        // would hold that completion there while this thread polls the
        // shared port directly.
        while budget > 0 {
            let mut bytes = 0;
            let mut key = 0;
            let mut overlapped = core::ptr::null_mut();
            // SAFETY: Every completion refers to an entry owned by this queue.
            let ret = unsafe {
                GetQueuedCompletionStatus(
                    port,
                    &mut bytes,
                    &mut key,
                    &mut overlapped,
                    timeout,
                )
            };
            if overlapped.is_null() {
                if ret != 0 {
                    timeout = 0;
                    continue;
                }
                if unsafe { GetLastError() } != WAIT_TIMEOUT {
                    crate::tracing::warn!("{}", iocp::last_error());
                }
                break;
            }
            budget -= 1;
            let entry = unsafe { &*overlapped.cast::<Entry>() };
            let key = entry.key;
            let ret = if native {
                if ret == 0 {
                    -(unsafe { GetLastError() }.cast_signed())
                } else {
                    bytes.cast_signed()
                }
            } else {
                entry.ret.load(core::sync::atomic::Ordering::Acquire)
            };
            if entry.port == self.rt.addr() {
                self.complete(key, Ok(ret));
            } else {
                entry.ret.store(ret, core::sync::atomic::Ordering::Release);
                unsafe { &*entry.ready }
                    .store(true, core::sync::atomic::Ordering::Release);
                unsafe {
                    PostQueuedCompletionStatus(
                        ptr::without_provenance_mut(entry.port),
                        bytes,
                        0,
                        overlapped,
                    )
                };
            }
            if self.is_empty() {
                break;
            }
            timeout = 0;
        }
    }

    #[inline]
    fn shutdown(&mut self) {
        let keys: alloc::vec::Vec<_> =
            self.tasks.iter().map(|(key, _)| key.to_u64()).collect();
        for key in keys {
            self.submit_abort(key);
        }
        while !self.tasks.is_empty() {
            self.wait(1);
        }
    }
}

link_builtins! {
    struct LinkSet: LocalIocp {
        #[cfg(feature = "builtins-clock")]
        clock: ClockModule,
        #[cfg(feature = "builtins-fs")]
        fs: FilesystemModule,
        #[cfg(feature = "builtins-fs")]
        fs_stream: FilesystemStreamModule,
        #[cfg(feature = "builtins-pipe")]
        pipe: PipeModule,
        #[cfg(feature = "builtins-process")]
        process: ProcessModule,
        #[cfg(feature = "builtins-socket")]
        socket: SocketModule,
        #[cfg(all(feature = "alloc", feature = "builtins-socket"))]
        socket_stream: SocketStreamModule,
        #[cfg(feature = "builtins-time")]
        time: TimeModule,
    }
}

/// A thread-local IOCP runtime module builder.
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
#[derive(Clone, Debug)]
pub struct LocalIocpBuilder {
    /// How many entries the submission queue reserves
    #[cfg_attr(
        feature = "clap",
        arg(
            env = "IOCP_CAPACITY",
            long = "iocp-capacity",
            default_value_t = Self::DEFAULT_CAPACITY,
            global = true,
        )
    )]
    pub capacity: u32,
}

impl Default for LocalIocpBuilder {
    #[inline]
    fn default() -> Self {
        Self {
            capacity: Self::DEFAULT_CAPACITY,
        }
    }
}

impl LocalIocpBuilder {
    const DEFAULT_CAPACITY: u32 = 1024;

    /// Creates a new [`LocalIocp`].
    pub fn build(self) -> Result<LocalIocp> {
        // Validate the number of entries
        let capacity = self.capacity;
        let entries = match capacity.checked_next_power_of_two() {
            Some(entries) => entries,
            None => {
                bail!(InvalidInput, "too large IOCP capacity: {capacity}")
            }
        };

        // Build a foreign runtime
        let builder = Self { capacity: entries };

        // Instantiate
        let rt = unsafe {
            CreateIoCompletionPort(INVALID_HANDLE_VALUE, ptr::null_mut(), 0, 1)
        };
        if rt.is_null() {
            return Err(iocp::last_error());
        }

        // Complete building a module
        Ok(LocalIocp::new(builder, rt))
    }
}

/// A thread-local IOCP runtime module.
pub struct LocalIocp {
    rt: Option<HANDLE>,
    is_started: bool,
    links: LinkSet,
    builder: LocalIocpBuilder,
}

impl LocalIocp {
    /// Creates a new local IOCP runtime module.
    #[inline]
    fn new(builder: LocalIocpBuilder, rt: HANDLE) -> Self {
        Self {
            rt: Some(rt),
            is_started: false,
            links: Default::default(),
            builder,
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.with_sq(move |sq| sq.is_empty())
    }

    #[cfg_attr(feature = "tracing-debug", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(self, cx),
    ))]
    fn submit_and_wait(&self, cx: &mut Context<'_>, want: usize) -> Poll<()> {
        // Enqueue
        self.with_sq(|sq| sq.drain());

        // Submit
        self.with_sq(|sq| sq.wait(want));

        // Yield
        if !self.is_empty() {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }

    #[inline]
    fn with_sq<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut LocalSubmissionQueue) -> R,
        R: 'static,
    {
        SQUEUE.with(f)
    }
}

impl fmt::Debug for LocalIocp {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalIocp")
            .field("is_started", &self.is_started)
            .field("links", &self.links)
            .finish()
    }
}

impl WorkModule for LocalIocp {
    fn start(&mut self, id: WorkId) -> Result<()> {
        // Validate
        if unsafe { !ID.as_ref_unchecked().is_nil() } {
            bail!(ResourceBusy, "another `IOCP` runtime is running");
        }

        // Register
        iocp::start(self.rt.unwrap())?;
        unsafe { *ID.as_mut_unchecked() = id };

        // Link submodules
        if let Err(error) = self.links.link(id, self) {
            unsafe { *ID.as_mut_unchecked() = WorkId::default() };
            iocp::stop(self.rt.unwrap());
            return Err(error);
        }

        // Initiate a submission queue
        SQUEUE.init(self.rt.take().unwrap(), self.builder.capacity.to_usize());

        // Complete
        self.is_started = true;
        Ok(())
    }
}

impl WorkHandle for LocalIocp {
    #[inline]
    fn block(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        // Block once
        self.submit_and_wait(cx, 1)
    }
}

impl Future for LocalIocp {
    type Output = ();

    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // Poll once
        self.submit_and_wait(cx, 0)
    }
}

impl Drop for LocalIocp {
    fn drop(&mut self) {
        // Do nothing if the module is not registered.
        if !self.is_started {
            if let Some(rt) = self.rt.take() {
                unsafe { CloseHandle(rt) };
            }
            return;
        }

        // Unregister
        // SAFETY: The module is registered.
        unsafe {
            let id = ID.as_mut_unchecked();
            debug_assert!(!id.is_nil());
            *id = WorkId::default()
        }

        // Destroy a submission queue
        let rt = SQUEUE.with(|sq| sq.rt);
        SQUEUE.destroy();
        iocp::stop(rt);

        // Complete
        self.is_started = false;
    }
}

struct State {
    entry: Option<Entry>,
    key: Option<u64>,
    repeat: Option<crate::fd::RawFd>,
    prepare: Option<Pin<Box<dyn Future<Output = Result<Entry>>>>>,
}

impl State {
    #[cfg(feature = "builtins-socket")]
    #[inline]
    fn spawn_local(self, ret: &'static IntoReturn<Result<i32>>) -> WorkId {
        #[::pin_project::pin_project]
        struct Work {
            #[pin]
            state: State,
            ret: &'static IntoReturn<Result<i32>>,
            work_id: WorkId,
        }

        impl Future for Work {
            type Output = ();

            #[cfg_attr(feature = "tracing-debug", ::tracing::instrument(
                level = tracing::Level::INFO,
                skip(self, cx),
                fields(self.work_id),
            ))]
            fn poll(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Self::Output> {
                let this = self.project();

                // Do nothing if the data is not taken yet.
                if this.ret.is_ready() {
                    return Poll::Pending;
                }

                // Poll next
                match this.state.poll_next(cx) {
                    Poll::Pending => Poll::Pending,

                    // Send
                    Poll::Ready(Some(ret)) => {
                        this.ret.write(ret);
                        this.work_id.wake(); // yield
                        Poll::Pending
                    }

                    // Close
                    Poll::Ready(None) => {
                        this.ret.close();
                        this.work_id.wake();
                        Poll::Ready(())
                    }
                }
            }
        }

        impl WorkHandle for Work {}

        let work_id = WorkId::current();
        crate::runtime::spawn_local_work(Work {
            state: self,
            ret,
            work_id,
        })
    }

    #[inline]
    fn submit(mut self: Pin<&mut Self>, multishot: bool) -> Poll<Result<i32>> {
        let key = match self.key {
            Some(key) => key,
            None => {
                let (key, poll) = SQUEUE.with(|sq| {
                    sq.submit(self.entry.take().unwrap(), multishot)
                });
                if poll.is_ready() {
                    return poll;
                }
                self.key = Some(key);
                key
            }
        };

        // Wait
        SQUEUE.with(|sq| sq.poll(key))
    }
}

impl Future for State {
    type Output = Result<i32>;

    #[inline]
    fn poll(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Self::Output> {
        // Submit
        let multishot = false;
        let poll = self.as_mut().submit(multishot);
        if poll.is_ready() {
            self.key = None;
        }
        poll
    }
}

cfg_select! {
    feature = "builtins-socket" => {
        impl Stream for State {
            type Item = Result<i32>;

            #[inline]
            fn poll_next(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Self::Item>> {
                // Submit
                if self.entry.is_none() && self.key.is_none() {
                    let fd = match &self.repeat {
                        Some(fd) => *fd,
                        None => return Poll::Ready(None),
                    };
                    let prepare = self.prepare.get_or_insert_with(|| {
                        Box::pin(self::socket::accept_entry(fd))
                    });
                    self.entry = match prepare.as_mut().poll(_cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(entry)) => Some(entry),
                        Poll::Ready(Err(error)) => {
                            self.prepare.take();
                            return Poll::Ready(Some(Err(error)));
                        }
                    };
                    self.prepare.take();
                }

                // Wait
                self.as_mut().poll(_cx).map(Some)
            }
        }
    }
    _ => {}
}

impl Drop for State {
    #[inline]
    fn drop(&mut self) {
        // Do nothing if the task is not submitted yet.
        let key = match self.key.take() {
            Some(key) => key,
            None => return,
        };

        // Enqueue
        // SAFETY: The queue is not thread-safe, thus not shared across threads.
        if let Some(sq) = unsafe { SQUEUE.0.as_mut_unchecked() } {
            sq.submit_abort(key);
            while sq.tasks.contains(key.to_usize()) {
                sq.wait(1);
            }
        }
    }
}

/// Executes an IOCP task.
#[inline]
fn block_on(entry: Entry) -> State {
    let repeat = if matches!(entry.operation, Operation::Accept(_)) {
        entry.fd
    } else {
        None
    };
    State {
        entry: Some(entry),
        key: None,
        repeat,
        prepare: None,
    }
}

/// Tries executing an IOCP task and handles the error code.
#[inline]
async fn try_block_on(entry: Entry) -> Result<i32> {
    block_on(entry).await
}

impl fmt::Debug for State {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("State")
            .field("entry", &self.entry)
            .field("key", &self.key)
            .finish()
    }
}
