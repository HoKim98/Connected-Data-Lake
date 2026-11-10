extern crate alloc;

#[cfg_attr(not(feature = "builtins-full"), allow(dead_code))]
mod io;

use alloc::collections::VecDeque;
#[cfg(feature = "clap")]
use alloc::string::String;
use core::{
    cell::UnsafeCell,
    fmt,
    pin::Pin,
    task::{Context, Poll},
};

use futures::Stream;
use io_uring::{cqueue, opcode, squeue, types};
use slab::Slab;

#[cfg(feature = "builtins-socket")]
use crate::edma::result::IntoReturn;
use crate::{
    edma::blocking::consts,
    error::{Error, bail},
    link_builtins,
    primitive::{ShortPrimitive, U64Primitive},
    result::Result,
    runtime::{WorkHandle, WorkId, WorkModule},
};

#[thread_local]
static ID: UnsafeCell<WorkId> = Default::default();

#[thread_local]
static SQUEUE: LocalSubmissionQueueGuard = Default::default();

#[derive(Debug)]
enum IoUringStore<T> {
    OneShot(Option<T>),
    MultiShot(VecDeque<T>),
}

impl<T> IoUringStore<T> {
    #[inline]
    fn new(multishot: bool) -> Self {
        if multishot {
            Self::MultiShot(Default::default())
        } else {
            Self::OneShot(Default::default())
        }
    }

    #[inline]
    const fn is_multishot(&self) -> bool {
        matches!(self, Self::MultiShot(_))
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
struct IoUringTask {
    work_id: WorkId,
    ret: IoUringStore<i32>,
}

impl IoUringTask {
    #[inline]
    const fn is_multishot(&self) -> bool {
        self.ret.is_multishot()
    }
}

#[derive(Debug)]
#[derive_const(Default)]
struct LocalSubmissionQueueGuard(UnsafeCell<Option<LocalSubmissionQueue>>);

impl LocalSubmissionQueueGuard {
    #[inline]
    fn destroy(&self) {
        // SAFETY: The queue is not thread-safe, thus not shared across threads.
        let sq = unsafe { self.0.as_mut_unchecked() };
        debug_assert!(
            sq.is_some(),
            "cannot call over another `io-uring runtime`"
        );

        *sq = None;
    }

    #[inline]
    fn init(&self) {
        // SAFETY: The queue is not thread-safe, thus not shared across threads.
        let sq = unsafe { self.0.as_mut_unchecked() };
        debug_assert!(
            sq.is_none(),
            "cannot call outside of `io-uring runtime`"
        );

        *sq = Some(Default::default());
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
            None => panic!("cannot call outside of `io-uring runtime`"),
        }
    }
}

#[derive(Debug)]
struct LocalSubmissionQueue {
    num_linked: usize,
    num_running: usize,
    queue: VecDeque<squeue::Entry>,
    tasks: Slab<IoUringTask>,
}

impl Default for LocalSubmissionQueue {
    #[inline]
    fn default() -> Self {
        Self {
            num_linked: Default::default(),
            num_running: Default::default(),
            queue: VecDeque::with_capacity(32),
            tasks: Slab::with_capacity(32),
        }
    }
}

impl LocalSubmissionQueue {
    #[cfg_attr(feature = "tracing-debug", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(self),
    ))]
    fn complete(&mut self, entry: cqueue::Entry) {
        // get
        let key = entry.user_data().to_usize();
        let task = match self.tasks.get_mut(key) {
            Some(task) => task,
            None => return,
        };

        // abort
        let ret = entry.result();
        if ret == -consts::ECANCELED {
            // wake
            task.work_id.wake();

            // abort
            self.num_running -= 1;
            self.tasks.remove(key);
            return;
        }

        // store
        task.ret.push_back(ret);

        // wake
        task.work_id.wake();

        // decrease the counter
        if !task.is_multishot() {
            self.num_running -= 1;
        }
    }

    #[cfg_attr(feature = "tracing-debug", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(self, sq),
    ))]
    #[inline]
    fn drain(&mut self, mut sq: squeue::SubmissionQueue) {
        let len = (sq.capacity() - sq.len()).min(self.queue.len());
        for entry in self.queue.drain(..len) {
            // SAFETY: Valid submission queue size
            if let Err(error) = unsafe { sq.push(&entry) } {
                crate::tracing::warn!(
                    "failed to push an io-uring entry: {error}"
                );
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
    fn poll(&mut self, key: u64) -> Poll<i32> {
        // get
        let key = key.to_usize();
        let task = match self.tasks.get_mut(key) {
            Some(task) => task,
            None => return Poll::Ready(-consts::EEXIST),
        };

        // validate
        let ret = match task.ret.pop_front() {
            Some(ret) => ret,
            None => return Poll::Pending,
        };

        // drop
        self.tasks.remove(key);

        // return
        Poll::Ready(ret)
    }

    #[cfg_attr(feature = "tracing-debug", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(self),
    ))]
    #[inline]
    fn poll_next(&mut self, key: u64) -> Poll<Option<i32>> {
        // get
        let key = key.to_usize();
        let task = match self.tasks.get_mut(key) {
            Some(task) => task,
            None => return Poll::Ready(None),
        };

        // take
        let ret = match task.ret.pop_front() {
            Some(ret) => ret,
            None => return Poll::Pending,
        };

        // return
        Poll::Ready(Some(ret))
    }

    #[cfg_attr(feature = "tracing-debug", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(self),
    ))]
    #[inline]
    fn submit(&mut self, entry: squeue::Entry, multishot: bool) -> u64 {
        // register a task
        let work_id = WorkId::current();
        let task = IoUringTask {
            work_id,
            ret: IoUringStore::new(multishot),
        };
        let key = self.tasks.insert(task).to_u64();

        // enqueue
        self.queue.push_back(entry.user_data(key));

        // start polling
        // SAFETY: This function is always safe even if the ID is invalid.
        unsafe { ID.as_ref_unchecked().wake() };

        // increase the counter
        self.num_running += 1;

        // chain
        if self.num_linked != 0 {
            for entry in
                self.queue.iter_mut().rev().skip(1).take(self.num_linked)
            {
                entry.set_user_data(key);
            }
            self.num_linked = 0;
        }

        // return
        key
    }

    #[inline]
    fn submit_abort(&mut self, key: u64) {
        // create a task
        let builder = types::CancelBuilder::user_data(key);
        let entry = opcode::AsyncCancel2::new(builder)
            .build()
            .user_data(u64::MAX); // outside the task slab: `complete` skips it

        // enqueue
        self.queue.push_back(entry)
    }

    #[cfg(feature = "builtins-socket")]
    #[inline]
    fn submit_link(&mut self, entry: squeue::Entry) {
        // enqueue
        let flags = squeue::Flags::IO_LINK | squeue::Flags::SKIP_SUCCESS;
        self.queue.push_back(entry.flags(flags).user_data(0));

        // increase the counter
        self.num_linked += 1;
    }
}

link_builtins! {
    struct LinkSet: LocalIoUring {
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

/// A thread-local io-uring runtime module builder.
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
#[derive(Clone, Debug)]
pub struct LocalIoUringBuilder {
    /// How many entries the submission and completion queues hold
    #[cfg_attr(
        feature = "clap",
        arg(
            env = "IO_URING_CAPACITY",
            long = "io-uring-capacity",
            default_value_t = Self::DEFAULT_CAPACITY,
            global = true,
        )
    )]
    pub capacity: u32,

    /// Whether to call non-blocking I/O without io-uring
    #[cfg_attr(
        feature = "clap",
        arg(
            env = "IO_URING_FORCE_NONBLOCK",
            long = "io-uring-force-nonblock",
            global = true,
        )
    )]
    pub force_nonblock: bool,
}

impl Default for LocalIoUringBuilder {
    #[inline]
    fn default() -> Self {
        Self {
            capacity: Self::DEFAULT_CAPACITY,
            force_nonblock: false,
        }
    }
}

impl LocalIoUringBuilder {
    const DEFAULT_CAPACITY: u32 = 1024;

    /// Creates a new [`LocalIoUring`].
    pub fn build(self) -> Result<LocalIoUring> {
        // Validate the number of entries
        let capacity = self.capacity;
        let entries = match capacity.checked_next_power_of_two() {
            Some(entries) => entries,
            None => {
                bail!(InvalidInput, "too large io-uring capacity: {capacity}")
            }
        };

        // Build a foreign runtime
        let mut builder = ::io_uring::IoUring::builder();
        builder.setup_coop_taskrun().setup_taskrun_flag();

        // Instantiate
        let rt = builder.dontfork().setup_single_issuer().build(entries)?;

        // Complete building a module
        Ok(LocalIoUring::new(self, rt))
    }
}

/// A thread-local io-uring runtime module.
pub struct LocalIoUring {
    rt: ::io_uring::IoUring,
    is_started: bool,
    links: LinkSet,
    builder: LocalIoUringBuilder,
}

impl LocalIoUring {
    /// Creates a new local tokio runtime module.
    #[inline]
    pub fn new(builder: LocalIoUringBuilder, rt: ::io_uring::IoUring) -> Self {
        Self {
            rt,
            is_started: false,
            links: Default::default(),
            builder,
        }
    }

    #[inline]
    const fn force_nonblock(&self) -> bool {
        self.builder.force_nonblock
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
        self.with_sq(|sq| {
            // SAFETY: No other [`squeue::SubmissionQueue`]s
            sq.drain(unsafe { self.rt.submission_shared() });
        });

        // Submit
        if let Err(error) = self.rt.submit_and_wait(want) {
            crate::tracing::error!(
                "failed to submit io-uring entries: {error}"
            );

            // retry
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }

        // Poll
        // SAFETY: No other [`cqueue::CompletionQueue`]s
        for cqe in unsafe { self.rt.completion_shared() } {
            self.with_sq(|sq| sq.complete(cqe))
        }

        // Yield
        if !self.is_empty() {
            cx.waker().wake_by_ref()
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

impl fmt::Debug for LocalIoUring {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalIoUring")
            .field("is_started", &self.is_started)
            .field("links", &self.links)
            .finish()
    }
}

impl WorkModule for LocalIoUring {
    fn start(&mut self, id: WorkId) -> Result<()> {
        // Validate
        if unsafe { !ID.as_ref_unchecked().is_nil() } {
            bail!(ResourceBusy, "another `io-uring` runtime is running");
        }

        // Register
        unsafe { *ID.as_mut_unchecked() = id };

        // Link submodules
        self.links.link(id, self)?;

        // Initiate a submission queue
        SQUEUE.init();

        // Complete
        self.is_started = true;
        Ok(())
    }
}

impl WorkHandle for LocalIoUring {
    #[inline]
    fn block(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        // Block once
        self.submit_and_wait(cx, 1)
    }
}

impl Future for LocalIoUring {
    type Output = ();

    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // Poll once
        self.submit_and_wait(cx, 0)
    }
}

impl Drop for LocalIoUring {
    fn drop(&mut self) {
        // Do nothing if the module is not registered.
        if !self.is_started {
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
        SQUEUE.destroy();

        // Complete
        self.is_started = false;
    }
}

#[derive(Debug)]
struct State {
    entry: squeue::Entry,
    key: Option<u64>,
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
                        this.ret.write(to_result(ret));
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
    fn submit(mut self: Pin<&mut Self>, multishot: bool) -> Option<u64> {
        match self.key {
            Some(key) => Some(key),
            None => {
                self.key = Some(
                    SQUEUE.with(|sq| sq.submit(self.entry.clone(), multishot)),
                );
                None
            }
        }
    }
}

impl Future for State {
    type Output = i32;

    #[inline]
    fn poll(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Self::Output> {
        // Submit
        let multishot = false;
        let key = match self.as_mut().submit(multishot) {
            Some(key) => key,
            None => return Poll::Pending,
        };

        // Wait
        let poll = SQUEUE.with(|sq| sq.poll(key));
        if poll.is_ready() {
            self.key = None;
        }
        poll
    }
}

impl Stream for State {
    type Item = i32;

    #[inline]
    fn poll_next(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        // Submit
        let multishot = true;
        let key = match self.submit(multishot) {
            Some(key) => key,
            None => return Poll::Pending,
        };

        // Wait
        SQUEUE.with(|sq| sq.poll_next(key))
    }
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
        SQUEUE.with(|sq| sq.submit_abort(key))
    }
}

/// Executes an io-uring task.
#[inline]
fn block_on(entry: squeue::Entry) -> State {
    State { entry, key: None }
}

/// Spawns a linked io-uring task.
#[cfg(feature = "builtins-socket")]
#[inline]
fn spawn_link(entry: squeue::Entry) {
    SQUEUE.with(|sq| sq.submit_link(entry))
}

#[inline]
fn to_result(ret: i32) -> Result<i32> {
    match ret {
        0.. => Ok(ret),
        _ => Err(Error::from_raw_os_error(-ret)),
    }
}

/// Tries executing an io-uring task and handles the error code.
#[inline]
async fn try_block_on(entry: squeue::Entry) -> Result<i32> {
    to_result(block_on(entry).await)
}
