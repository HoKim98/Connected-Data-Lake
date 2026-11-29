use core::{
    cell::UnsafeCell,
    fmt,
    marker::PhantomData,
    mem,
    pin::Pin,
    ptr,
    task::{Context, Poll},
};

use pin_project::pin_project;

#[cfg(feature = "alloc")]
use crate::error::Error;
use crate::{boxed::SBox, primitive::Primitive, result::Result};

use super::{
    gc_queue::GarbageQueue,
    register::{ContextRegisterBar, GuestRegisterBar},
    work::{Work, WorkState},
    work_handle::WorkHandle,
    work_id::{RawWorkId, WorkId},
    work_module::WorkModule,
    work_queue::{DefaultWorkQueue, WorkQueue},
    work_tree::WorkTree,
};

/// A reference to the runtime that has control of the thread.
#[cfg_attr(any(feature = "std", feature = "sys"), thread_local)]
static LOCAL_RUNTIME: LocalRuntimeRef = LocalRuntimeRef::null();

struct LocalRuntimeRef(UnsafeCell<*const LocalRuntime>);

impl LocalRuntimeRef {
    #[inline]
    const fn null() -> Self {
        Self(UnsafeCell::new(ptr::null()))
    }

    #[inline]
    #[track_caller]
    unsafe fn enter<'a, WQ>(
        &self,
        sched: *const LocalRuntime<WQ>,
    ) -> LocalRuntimeGuard<'a>
    where
        WQ: ?Sized,
    {
        // SAFETY: This function should be called only once within a loop.
        unsafe {
            let ptr = self
                .0
                .get()
                .cast::<*const LocalRuntime<WQ>>()
                .as_mut_unchecked();
            assert!(ptr.is_null(), "cannot call over another `runtime`");
            *ptr = &*sched;
        }
        LocalRuntimeGuard {
            _private: PhantomData,
        }
    }

    #[inline]
    #[track_caller]
    unsafe fn exit(&self) {
        // SAFETY: This function should be called while entered.
        unsafe {
            let ptr = self.0.get().as_mut_unchecked();
            assert!(!ptr.is_null(), "cannot call outside of `runtime`");
            *ptr = ptr::null();
        }
    }

    #[inline]
    #[track_caller]
    fn with<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&LocalRuntime) -> R,
        R: 'static,
    {
        // SAFETY: This function should be called while entered.
        unsafe {
            let ptr = self.0.get().as_mut_unchecked();
            assert!(!ptr.is_null(), "cannot call outside of `runtime`");
            f((*ptr).as_ref_unchecked())
        }
    }
}

/// A guard that notifies the [`LocalRuntime`] that the current thread has
/// entered the current thread. If this is dropped, it means that the runtime
/// has left control over the thread.
pub struct LocalRuntimeGuard<'a> {
    _private: PhantomData<&'a mut ()>,
}

impl Drop for LocalRuntimeGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        // SAFETY: The runtime must is entered.
        unsafe { LOCAL_RUNTIME.exit() }
    }
}

/// An universal thread-local runtime.
pub struct LocalRuntime<WQ = DefaultWorkQueue>
where
    WQ: ?Sized,
{
    bar: UnsafeCell<GuestRegisterBar>,
    gc_queue: UnsafeCell<GarbageQueue>,
    init: UnsafeCell<Option<*mut dyn Future<Output = ()>>>,
    work_queue: UnsafeCell<SBox<WQ>>,
    work_tree: UnsafeCell<WorkTree>,
}

#[cfg(feature = "alloc")]
impl<WQ> crate::default::TryDefault for LocalRuntime<WQ>
where
    Error: From<WQ::Error>,
    WQ: crate::default::TryDefault + WorkQueue + 'static,
{
    #[inline]
    fn try_default() -> Result<Self> {
        let wq = crate::default::TryDefault::try_default()?;
        LocalRuntime::new(wq)
    }
}

#[cfg(feature = "alloc")]
impl crate::default::TryDefault for LocalRuntime<dyn WorkQueue> {
    #[inline]
    fn try_default() -> Result<Self> {
        let wq = DefaultWorkQueue::try_default()?;
        LocalRuntime::new_dyn(wq)
    }
}

impl<WQ> fmt::Debug for LocalRuntime<WQ>
where
    WQ: fmt::Debug,
{
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalRuntime")
            .field("bar", unsafe { self.bar.as_ref_unchecked() })
            .field("gc_queue", unsafe { self.gc_queue.as_ref_unchecked() })
            .field("work_queue", unsafe { self.work_queue.as_ref_unchecked() })
            .field("work_tree", unsafe { self.work_tree.as_ref_unchecked() })
            .finish()
    }
}

impl LocalRuntime<dyn WorkQueue> {
    /// Creates a new [`LocalRuntime`] with given work queue.
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn new_dyn<WQ>(wq: WQ) -> Result<Self>
    where
        WQ: WorkQueue + 'static,
    {
        let wq: SBox<dyn WorkQueue> = SBox::new(wq);
        Self::new_inner(wq)
    }
}

impl<WQ> LocalRuntime<WQ>
where
    WQ: WorkQueue + 'static,
{
    /// Creates a new [`LocalRuntime`] with given global work queue.
    #[inline]
    pub fn from_static(wq: &'static mut WQ) -> Result<Self> {
        let wq = SBox::from_static(wq);
        Self::new_inner(wq)
    }

    /// Creates a new [`LocalRuntime`] with given work queue.
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn new(wq: WQ) -> Result<Self> {
        let wq = SBox::new(wq);
        Self::new_inner(wq)
    }
}

impl LocalRuntime {
    /// Executes the given future till the end.
    #[track_caller]
    #[inline]
    pub fn block_on<F>(&self, future: F) -> F::Output
    where
        F: Future,
    {
        // Enter
        // SAFETY: The guard's lifetime is bound to the closure.
        let guard = unsafe { self.enter_unchecked() };

        // Poll
        // SAFETY: The runtime is entered.
        let output = unsafe { self.block_on_inner(future) };

        // Exit by order
        drop(guard);

        // Return
        output
    }

    /// Executes the given future till the end.
    ///
    /// # Safety
    ///
    /// The runtime should be entered.
    #[inline]
    #[track_caller]
    pub unsafe fn block_on_over_guard<F>(future: F) -> F::Output
    where
        F: Future + 'static,
    {
        LOCAL_RUNTIME.with(|rt| unsafe { rt.block_on_inner(future) })
    }

    /// Informs the current thread that the runtime is initialized and
    /// can be entered.
    #[inline]
    #[track_caller]
    pub fn enter(&self) -> LocalRuntimeGuard<'_> {
        unsafe {
            // Enter to the `init` work
            self.enter_to_init();

            // Enter
            self.enter_unchecked()
        }
    }

    /// Polls each work once.
    #[inline]
    pub fn poll(&self) {
        // Enter
        // SAFETY: The guard's lifetime is bound to the closure.
        let guard = unsafe { self.enter_unchecked() };

        // Poll
        // SAFETY: The runtime is entered.
        unsafe { self.poll_unchecked() };

        // Exit by order
        drop(guard)
    }

    /// Polls each work once on the current runtime.
    ///
    /// # Safety
    ///
    /// The runtime should be entered.
    #[inline]
    pub unsafe fn poll_over_guard() {
        LOCAL_RUNTIME.with(|rt| unsafe {
            // Poll
            rt.poll_unchecked();

            // Enter to the `init` work
            rt.enter_to_init()
        })
    }

    /// Adds a thread-local future to be executed.
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn spawn_local<F>(&mut self, future: F) -> Option<WorkId>
    where
        F: Future<Output = ()> + 'static,
    {
        let guard = self.enter();
        let id = self.spawn_local_inner(future)?;
        drop(guard);
        Some(id)
    }

    /// Adds a thread-local module to be executed.
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn spawn_local_module<M>(&mut self, module: M) -> Result<WorkId>
    where
        M: WorkModule + 'static,
    {
        let guard = self.enter();
        let id = self.spawn_local_module_inner(module)?;
        drop(guard);
        Ok(id)
    }
}

impl<WQ> LocalRuntime<WQ>
where
    WQ: WorkQueue + ?Sized,
{
    const NUM_BUILTIN_WORKS: RawWorkId = RawWorkId::THREE;
    const WORK_ID_IDLE: WorkId = WorkId(RawWorkId::ZERO);
    const WORK_ID_INIT: WorkId = WorkId(RawWorkId::ONE);
    const WORK_ID_RUNTIME: WorkId = WorkId(RawWorkId::TWO);

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == Self::NUM_BUILTIN_WORKS
    }

    #[inline]
    pub fn len(&self) -> RawWorkId {
        self.with_work_tree(|work_tree| work_tree.len())
    }
}

impl<WQ> LocalRuntime<WQ>
where
    WQ: ?Sized,
{
    /// Informs the current thread that the runtime is initialized and
    /// can be entered, without any verification.
    ///
    /// # Safety
    ///
    /// This thread runs no runtime.
    #[inline]
    #[track_caller]
    unsafe fn enter_unchecked<'a>(&self) -> LocalRuntimeGuard<'a> {
        unsafe { LOCAL_RUNTIME.enter(self) }
    }
}

impl<WQ> LocalRuntime<WQ>
where
    WQ: WorkQueue + ?Sized,
{
    /// Creates a new [`LocalRuntime`] with given contained work queue.
    #[cfg(feature = "alloc")]
    fn new_inner(wq: SBox<WQ>) -> Result<Self> {
        /// An idle work.
        #[derive(Debug)]
        struct Idle;

        impl Future for Idle {
            type Output = ();

            #[inline]
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                Poll::Pending
            }
        }

        impl WorkHandle for Idle {}

        /// A blocking(init) work.
        #[derive(Debug)]
        struct Init;

        impl Future for Init {
            type Output = ();

            #[inline]
            fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                LOCAL_RUNTIME.with(|rt| {
                    // SAFETY: The handle is pinned in a closure.
                    let poll = rt.with_init(|handle| unsafe {
                        Pin::new_unchecked(handle).poll(cx)
                    });

                    // terminate
                    if poll.is_ready() {
                        // SAFETY: The work is terminated.
                        unsafe {
                            *rt.init.as_mut_unchecked() = None;
                        }
                    }
                    poll
                })
            }
        }

        impl WorkHandle for Init {}

        /// A runtime itself.
        #[derive(Debug)]
        struct LocalRuntime;

        impl Future for LocalRuntime {
            type Output = ();

            #[inline]
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
                Poll::Pending
            }
        }

        impl WorkHandle for LocalRuntime {}

        // Get the idle work queue state
        // SAFETY: The pointer's lifetime is bound as 'static, so pinned.
        let mut work_tree = WorkTree::default();

        // Spawn 'idle` work as PID `0`
        let handle: *mut dyn WorkHandle = &mut Idle;
        let work = Work::new_builder_static(handle);
        let ppid = work_tree
            .insert(Self::WORK_ID_IDLE, work)
            .expect("failed to spawn an `idle` work");
        debug_assert_eq!(ppid, Self::WORK_ID_IDLE);

        // Spawn `init` work as PID `1`
        let handle: *mut dyn WorkHandle = &mut Init;
        let work = Work::new_builder_static(handle).spawn();
        let id = work_tree
            .insert(ppid, work)
            .expect("failed to spawn an `init` work");
        debug_assert_eq!(id, Self::WORK_ID_INIT);

        // Spawn `runtime` work as PID `2`
        let handle: *mut dyn WorkHandle = &mut LocalRuntime;
        let work = Work::new_builder_static(handle);
        let id = work_tree
            .insert(ppid, work)
            .expect("failed to spawn a `runtime` work");
        debug_assert_eq!(id, Self::WORK_ID_RUNTIME);

        // Complete spawning builtin works
        debug_assert_eq!(work_tree.len(), Self::NUM_BUILTIN_WORKS);

        // Complete booting
        Ok(Self {
            bar: Default::default(),
            gc_queue: Default::default(),
            init: Default::default(),
            work_queue: UnsafeCell::new(wq),
            work_tree: UnsafeCell::new(work_tree),
        })
    }

    /// Executes the given future till the end.
    #[track_caller]
    unsafe fn block_on_inner<F>(&self, future: F) -> F::Output
    where
        F: Future,
    {
        #[pin_project]
        struct BlockedFuture<'a, F>
        where
            F: Future,
        {
            #[pin]
            future: F,
            ret: &'a mut Option<F::Output>,
        }

        impl<F> Future for BlockedFuture<'_, F>
        where
            F: Future,
        {
            type Output = ();

            #[inline]
            fn poll(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Self::Output> {
                let this = self.project();
                match this.future.poll(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(output) => {
                        **this.ret = Some(output);
                        Poll::Ready(())
                    }
                }
            }
        }

        // Construct a new work
        let mut ret = None;
        let mut future = {
            // SAFETY: The lifetime is bound to the closure.
            // SAFETY: No data race.
            let ret = unsafe { super::utils::erase_lifetime_mut(&mut ret) };
            BlockedFuture { future, ret }
        };
        // SAFETY: The lifetime is bound to the closure.
        let handle = unsafe {
            mem::transmute::<
                &mut dyn Future<Output = ()>,
                *mut dyn Future<Output = ()>,
            >(&mut future)
        };

        // Spawn
        self.spawn_local_work_init(handle)
            .expect("cannot call over another `block_on`");

        // Wait
        // SAFETY: The runtime is entered.
        unsafe {
            while ret.is_none() {
                self.poll_unchecked()
            }
        }

        // Exit by order
        drop(future);

        // Return
        // SAFETY: The blocking work cannot be aborted.
        unsafe { ret.unwrap_unchecked() }
    }

    #[inline]
    fn current_work_id(&self) -> WorkId {
        self.with_bar(|bar| bar.context.work_id())
    }

    /// # Safety
    ///
    /// The runtime should be entered. The work should be not in the queue.
    #[inline]
    unsafe fn enqueue(&self, id: WorkId) {
        // SAFETY: The runtime is entered. The work is not in the queue yet.
        // This means that there is at least one free space.
        self.with_work_queue_mut(|wq| unsafe { wq.enqueue_unchecked(id) });
    }

    /// Enters to the `init` work.
    ///
    /// # Safety
    ///
    /// The runtime should be entered. The runtime should be idle.
    #[inline]
    unsafe fn enter_to_init(&self) {
        self.with_bar_mut(|bar| {
            let mut context = ContextRegisterBar::new_static();
            context.set_work_id(Self::WORK_ID_INIT);
            bar.set(context)
        })
    }

    /// # Safety
    ///
    /// The runtime should be entered.
    #[inline]
    unsafe fn poll_work(&self, work: Pin<&Work>, blocking: bool) -> WorkState {
        // Context switching
        self.with_bar_mut(|bar| bar.set(work.context()));

        let waker = super::waker::current_waker();
        let mut cx = Context::from_waker(waker);
        unsafe { work.poll(&mut cx, blocking) }
    }

    /// # Safety
    ///
    /// The runtime should be entered.
    #[cfg_attr(feature = "tracing-debug", ::tracing::instrument(
        name = "sched",
        level = tracing::Level::INFO,
        skip(self),
    ))]
    #[inline]
    unsafe fn poll_work_spawned(&self, id: WorkId, blocking: bool) {
        #[cfg(feature = "tracing-debug")]
        ::tracing::debug!("entered");

        // SAFETY: The work's lifetime is bound to the closure.
        let work = match self
            .with_work_tree(|work_tree| unsafe { work_tree.get(id) })
        {
            None => cfg_select! {
                debug_assertions => panic!("dead work in queue: {id}"),
                _ => return,
            },
            Some(work) => work,
        };

        // SAFETY: The runtime is entered.
        let state = unsafe { self.poll_work(work, blocking) };

        // A work the poll spawns may grow the work tree and move this work.
        // SAFETY: The work's lifetime is bound to the closure.
        let work = match &state {
            WorkState::Pending => work,
            _ => match self
                .with_work_tree(|work_tree| unsafe { work_tree.get(id) })
            {
                None => return,
                Some(work) => work,
            },
        };
        match state {
            WorkState::Pending => {
                // Do nothing, just wait
                #[cfg(feature = "tracing-debug")]
                ::tracing::debug!("pending");
            }
            WorkState::Yield => {
                #[cfg(feature = "tracing-debug")]
                ::tracing::debug!("yield");

                // Works that are not spawned will be scheduled separately
                if !work.is_spawned() {
                    return;
                }

                // Wake the work
                work.wake();

                // Enqueue the work
                // SAFETY: The runtime is entered and the work is not in
                // the queue yet.
                unsafe { self.enqueue(id) }
            }
            WorkState::Ready => {
                #[cfg(feature = "tracing-debug")]
                ::tracing::debug!("ready");

                // Works that are not spawned will be aborted separately
                if !work.is_spawned() {
                    return;
                }

                // Abort the work
                work.abort();

                // Reserve cleaning up
                self.with_gc_queue_mut(|gc_queue| gc_queue.enqueue(id))
            }
        }
    }

    /// Polls each work once.
    ///
    /// # Safety
    ///
    /// The runtime should be entered.
    #[track_caller]
    unsafe fn poll_unchecked(&self) {
        // Schedule
        let len = self.with_work_queue(|wq| wq.len());
        if len > 1 {
            // Busy-poll
            for _ in 0..len {
                match self.with_work_queue_mut(|wq| wq.dequeue()) {
                    None => break,
                    Some(id) => {
                        let blocking = self.with_work_queue(|wq| wq.is_empty());
                        unsafe { self.poll_work_spawned(id, blocking) }
                    }
                }
            }
        } else if let Some(id) = self.with_work_queue_mut(|wq| wq.dequeue()) {
            // Block on
            let blocking = true;
            unsafe { self.poll_work_spawned(id, blocking) }
        } else {
            #[cfg(debug_assertions)]
            panic!("no active works")
        }

        // Garbage Collection
        self.with_gc_queue_mut(|gc_queue| {
            let len = gc_queue.len();
            for _ in 0..len {
                let id = match gc_queue.dequeue() {
                    None => break,
                    Some(id) => id,
                };

                self.with_work_tree_mut(|work_tree| {
                    if let Some(work) = work_tree.get_leaf(id)
                        && work.terminate().is_ready()
                    {
                        // Do nothing if the PID is `init`
                        if id == Self::WORK_ID_INIT {
                            return;
                        }

                        // Wake up the parent
                        'wake_parent: {
                            if let Some(parent) = work_tree.get_parent(id) {
                                // Do nothing if the parent work stands
                                // queued.
                                if !parent.is_spawned() || parent.is_queued() {
                                    break 'wake_parent;
                                }

                                // Wake the target work
                                parent.wake();

                                // Enqueue the target work
                                // SAFETY: The runtime is entered and the work
                                // is not in the
                                // queue.
                                unsafe { self.enqueue(parent.work_id()) }
                            }
                        }

                        // Remove
                        work_tree.remove_leaf(id)
                    } else {
                        // Requeue
                        gc_queue.enqueue(id)
                    }
                })
            }
        })
    }

    /// Adds a thread-local future to be executed.
    #[cfg(feature = "alloc")]
    #[inline]
    fn spawn_local_inner<F>(&self, future: F) -> Option<WorkId>
    where
        F: Future<Output = ()> + 'static,
    {
        #[pin_project]
        struct SpawnedFuture<F> {
            #[pin]
            future: F,
        }

        impl<F> Future for SpawnedFuture<F>
        where
            F: Future<Output = ()>,
        {
            type Output = F::Output;

            #[inline]
            fn poll(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Self::Output> {
                let this = self.project();
                this.future.poll(cx)
            }
        }

        impl<F> WorkHandle for SpawnedFuture<F> where F: Future<Output = ()> {}

        // Construct a new work
        self.spawn_local_work_inner(SpawnedFuture { future })
    }

    /// Adds a thread-local module to be executed.
    #[cfg(feature = "alloc")]
    #[inline]
    fn spawn_local_module_inner<M>(&self, module: M) -> Result<WorkId>
    where
        M: WorkModule + 'static,
    {
        // Construct a new module
        let work = Work::new_builder(module).spawn();

        // Register the module
        let parent = Self::WORK_ID_RUNTIME;
        let id = match self
            .with_work_tree_mut(|work_tree| work_tree.insert(parent, work))
        {
            None => crate::error::bail!(OutOfMemory, "too many works"),
            Some(id) => id,
        };

        // Start
        self.with_work_tree_mut(|work_tree| {
            // SAFETY: The module must be exist.
            let work = unsafe { work_tree.get(id).unwrap_unchecked() };

            // SAFETY: Same handle type
            if let Err(error) = unsafe { work.start::<M>() } {
                work_tree.remove_leaf(id);
                return Err(error);
            }

            // Enqueue
            self.with_work_queue_mut(|wq| unsafe { wq.enqueue_unchecked(id) });
            Ok(id)
        })
    }

    /// Adds a thread-local work to be executed as a `init`.
    #[inline]
    fn spawn_local_work_init(
        &self,
        handle: *mut dyn Future<Output = ()>,
    ) -> Option<WorkId> {
        // Register the work
        // SAFETY: It works only when there are no other `init` work running.
        unsafe {
            let init = self.init.as_mut_unchecked();
            if init.is_some() {
                return None;
            }
            *init = Some(handle)
        };

        // Reset the registers
        let id = Self::WORK_ID_INIT;
        self.with_work_tree_mut(|work_tree| {
            // SAFETY: The module must be exist.
            let work =
                unsafe { work_tree.get(id).expect("missing `init` work") };

            work.reset()
        });

        // Enqueue
        self.with_work_queue_mut(|wq| unsafe { wq.enqueue_unchecked(id) });
        Some(id)
    }

    /// Adds a thread-local work to be executed.
    #[cfg(feature = "alloc")]
    #[inline]
    fn spawn_local_work_inner<F>(&self, future: F) -> Option<WorkId>
    where
        F: WorkHandle + 'static,
    {
        // Construct a new work
        let work = Work::new_builder(future).spawn();

        // Register the work
        let parent = self.current_work_id();
        let id = self
            .with_work_tree_mut(|work_tree| work_tree.insert(parent, work))?;

        // Enqueue
        self.with_work_queue_mut(|wq| unsafe { wq.enqueue_unchecked(id) });
        Some(id)
    }

    #[inline]
    fn with_bar<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&GuestRegisterBar) -> R,
        R: 'static,
    {
        let bar = unsafe { self.bar.as_ref_unchecked() };
        f(bar)
    }

    #[inline]
    fn with_bar_mut<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut GuestRegisterBar) -> R,
        R: 'static,
    {
        let bar = unsafe { self.bar.as_mut_unchecked() };
        f(bar)
    }

    #[inline]
    fn with_gc_queue_mut<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut GarbageQueue) -> R,
        R: 'static,
    {
        let gc_queue = unsafe { self.gc_queue.as_mut_unchecked() };
        f(gc_queue)
    }

    #[inline]
    fn with_init<F>(&self, f: F) -> Poll<()>
    where
        F: FnOnce(&mut dyn Future<Output = ()>) -> Poll<()>,
    {
        match unsafe { *self.init.as_mut_unchecked() } {
            // SAFETY: The handle is pinned in a closure.
            Some(handle) => unsafe { f(handle.as_mut_unchecked()) },
            None => Poll::Pending,
        }
    }

    #[inline]
    fn with_work_queue<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&WQ) -> R,
        R: 'static,
    {
        let wq = unsafe { &**self.work_queue.as_ref_unchecked() };
        f(wq)
    }

    #[inline]
    fn with_work_queue_mut<F, R>(&self, f: F) -> R
    where
        F: FnOnce(Pin<&mut WQ>) -> R,
        R: 'static,
    {
        let wq = unsafe {
            Pin::new_unchecked(&mut **self.work_queue.as_mut_unchecked())
        };
        f(wq)
    }

    #[inline]
    fn with_work_tree<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&WorkTree) -> R,
        R: 'static,
    {
        let work_tree = unsafe { self.work_tree.as_ref_unchecked() };
        f(work_tree)
    }

    #[inline]
    fn with_work_tree_mut<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut WorkTree) -> R,
        R: 'static,
    {
        let work_tree = unsafe { self.work_tree.as_mut_unchecked() };
        f(work_tree)
    }
}

impl<WQ> Drop for LocalRuntime<WQ>
where
    WQ: ?Sized,
{
    #[inline]
    fn drop(&mut self) {
        // SAFETY: This thread runs no runtime.
        unsafe {
            let guard = self.enter_unchecked();

            // Shutdown
            self.work_tree.as_mut_unchecked().clear();

            drop(guard)
        }
    }
}

/// Forces the runtime to be activated.
///
/// # Panics
///
/// Panics if the runtime is not running yet.
#[inline]
#[track_caller]
pub fn assert_running() {
    LOCAL_RUNTIME.with(move |_| ())
}

#[cfg(feature = "alloc")]
#[inline]
pub fn spawn_local<F>(future: F) -> WorkId
where
    F: Future<Output = ()> + 'static,
{
    LOCAL_RUNTIME
        .with(|rt| rt.spawn_local_inner(future))
        .expect("too many works")
}

#[cfg(feature = "alloc")]
#[inline]
pub fn spawn_local_module<M>(module: M) -> Result<WorkId>
where
    M: WorkModule + 'static,
{
    LOCAL_RUNTIME.with(|rt| rt.spawn_local_module_inner(module))
}

#[cfg(feature = "alloc")]
#[inline]
pub fn spawn_local_work<F>(future: F) -> WorkId
where
    F: WorkHandle + 'static,
{
    LOCAL_RUNTIME
        .with(|rt| rt.spawn_local_work_inner(future))
        .expect("too many works")
}

/// ABI Implementations.
mod abi {
    use super::{LOCAL_RUNTIME, WorkId};

    #[unsafe(export_name = "wasm-direct::runtime::abort")]
    extern "C" fn __abort(target: WorkId) {
        LOCAL_RUNTIME.with(|rt| {
            #[cfg(feature = "tracing-debug")]
            ::tracing::debug!("abort: {target}");

            // Load the current work ID
            let source = rt.current_work_id();

            // Abort the current work
            if source == target {
                return __abort_current();
            }

            rt.with_work_tree_mut(|work_tree| {
                // Do nothing if the target work is not a child.
                if !work_tree.is_child(source, target) {
                    return;
                };

                // SAFETY: The work should be exists.
                let work = unsafe { work_tree.get(target).unwrap_unchecked() };

                // Do nothing if the work is not spawned.
                if !work.is_spawned() {
                    return;
                }

                // Abort the target work
                let is_queued = work.is_queued();
                work.abort();

                // Do nothing if the work stands queued.
                if is_queued {
                    return;
                }

                // Enqueue the target work to start termination
                // SAFETY: The runtime is entered and the work is not in the
                // queue.
                unsafe { rt.enqueue(target) }
            })
        })
    }

    /// Aborts the current work.
    #[unsafe(export_name = "wasm-direct::runtime::current::abort")]
    extern "C" fn __abort_current() {
        LOCAL_RUNTIME.with(|rt| {
            rt.with_bar_mut(|bar| {
                #[cfg(feature = "tracing-debug")]
                ::tracing::debug!("abort-current: {}", bar.context.work_id());

                // Do nothing if the work is not spawned.
                if !bar.context.is_spawned() {
                    return;
                }

                // Abort the current work
                bar.state.abort()
            })
        })
    }

    #[unsafe(export_name = "wasm-direct::runtime::current::id")]
    extern "C" fn __id() -> WorkId {
        LOCAL_RUNTIME.with(|rt| rt.current_work_id())
    }

    #[unsafe(export_name = "wasm-direct::runtime::is-terminated")]
    extern "C" fn __is_terminated(target: WorkId) -> bool {
        LOCAL_RUNTIME.with(|rt| {
            // Load the current work ID
            let source = rt.current_work_id();

            // Always return `false` if the ID refers to the current work.
            if source == target {
                return false;
            }

            rt.with_work_tree(|work_tree| {
                // Do nothing if the target work is not a child.
                if !work_tree.is_child(source, target) {
                    return true; // Regard as terminated
                };

                // SAFETY: The work should be exists.
                let work = unsafe { work_tree.get(target).unwrap_unchecked() };

                // Returns the target work's state.
                work.is_terminated()
            })
        })
    }

    /// Wakes the current work.
    #[unsafe(export_name = "wasm-direct::runtime::wake")]
    extern "C" fn __wake(target: WorkId) {
        LOCAL_RUNTIME.with(|rt| {
            #[cfg(feature = "tracing-debug")]
            ::tracing::debug!("wake: {target}");

            // Load the current work ID
            let source = rt.current_work_id();

            // Wake the current work
            if source == target {
                return __wake_current();
            }

            rt.with_work_tree(|work_tree| {
                // Do nothing if the target work is terminated.
                let work = match unsafe { work_tree.get(target) } {
                    None => return,
                    Some(work) => work,
                };

                // Do nothing if the work stands queued.
                if !work.is_spawned() || work.is_queued() {
                    return;
                }

                // Wake the target work
                work.wake();

                // Enqueue the target work
                // SAFETY: The runtime is entered and the work is not in the
                // queue.
                unsafe { rt.enqueue(target) }
            })
        })
    }

    #[unsafe(export_name = "wasm-direct::runtime::current::wake")]
    extern "C" fn __wake_current() {
        LOCAL_RUNTIME.with(|rt| {
            rt.with_bar_mut(|bar| {
                #[cfg(feature = "tracing-debug")]
                ::tracing::debug!("wake-current: {}", bar.context.work_id());
                bar.state.wake()
            })
        })
    }

    #[unsafe(export_name = "wasm-direct::runtime::current::will-abort")]
    extern "C" fn __will_abort() -> bool {
        LOCAL_RUNTIME.with(|rt| rt.with_bar(|bar| bar.state.will_abort()))
    }

    #[unsafe(export_name = "wasm-direct::runtime::current::will-wake")]
    extern "C" fn __will_wake() -> bool {
        LOCAL_RUNTIME.with(|rt| rt.with_bar(|bar| bar.state.will_wake()))
    }
}
