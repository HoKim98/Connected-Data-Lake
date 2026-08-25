extern crate alloc;

use alloc::rc::Rc;
use core::{
    cell::UnsafeCell,
    fmt,
    marker::PhantomData,
    mem,
    pin::Pin,
    task::{Context, Poll},
};
use pin_project::pin_project;

use crate::{
    boxed::SBox,
    error::Error,
    primitive::{Primitive, ShortPrimitive},
    result::Result,
    work_queue::WorkQueue as _,
};

use super::{
    gc_queue::GarbageQueue,
    register::{ContextRegisterBar, GuestRegisterBar},
    waker::WakeTokenRef,
    work::{Work, WorkCall, WorkState},
    work_handle::WorkHandle,
    work_id::{RawWorkId, WorkId},
    work_module::WorkModule,
    work_queue::{DefaultWorkQueue, WorkQueue},
    work_tree::{
        ClosingSubtree, DetachedWork, PreparedLease, WorkLease, WorkLeaseError,
        WorkPollAction, WorkTree,
    },
};

struct RuntimeQueueVtable {
    dequeue: unsafe fn(*const ()) -> Option<WorkId>,
    enqueue: unsafe fn(*const (), WorkId),
    is_empty: unsafe fn(*const ()) -> bool,
    len: unsafe fn(*const ()) -> RawWorkId,
}

trait RuntimeQueueVtableProvider {
    const VTABLE: RuntimeQueueVtable;
}

impl<WQ> RuntimeQueueVtableProvider for WQ
where
    WQ: WorkQueue + ?Sized,
{
    const VTABLE: RuntimeQueueVtable = RuntimeQueueVtable {
        dequeue: runtime_queue_dequeue::<WQ>,
        enqueue: runtime_queue_enqueue::<WQ>,
        is_empty: runtime_queue_is_empty::<WQ>,
        len: runtime_queue_len::<WQ>,
    };
}

unsafe fn runtime_queue_dequeue<WQ>(ptr: *const ()) -> Option<WorkId>
where
    WQ: WorkQueue + ?Sized,
{
    // SAFETY: `ptr` was created from the matching queue field.
    let cell = unsafe { ptr.cast::<UnsafeCell<SBox<WQ>>>().as_ref_unchecked() };
    // SAFETY: The runtime serializes access to its local queue.
    let queue = unsafe { Pin::new_unchecked(&mut **cell.as_mut_unchecked()) };
    queue.dequeue()
}

unsafe fn runtime_queue_enqueue<WQ>(ptr: *const (), id: WorkId)
where
    WQ: WorkQueue + ?Sized,
{
    // SAFETY: `ptr` was created from the matching queue field.
    let cell = unsafe { ptr.cast::<UnsafeCell<SBox<WQ>>>().as_ref_unchecked() };
    // SAFETY: The runtime serializes access and reserved capacity.
    let queue = unsafe { Pin::new_unchecked(&mut **cell.as_mut_unchecked()) };
    unsafe { queue.enqueue_unchecked(id) }
}

unsafe fn runtime_queue_is_empty<WQ>(ptr: *const ()) -> bool
where
    WQ: WorkQueue + ?Sized,
{
    // SAFETY: `ptr` was created from the matching queue field.
    let cell = unsafe { ptr.cast::<UnsafeCell<SBox<WQ>>>().as_ref_unchecked() };
    unsafe { &**cell.as_ref_unchecked() }.is_empty()
}

unsafe fn runtime_queue_len<WQ>(ptr: *const ()) -> RawWorkId
where
    WQ: WorkQueue + ?Sized,
{
    // SAFETY: `ptr` was created from the matching queue field.
    let cell = unsafe { ptr.cast::<UnsafeCell<SBox<WQ>>>().as_ref_unchecked() };
    unsafe { &**cell.as_ref_unchecked() }.len()
}

#[derive(Copy, Clone)]
struct RuntimeContext {
    bar: *const UnsafeCell<GuestRegisterBar>,
    gc_queue: *const UnsafeCell<GarbageQueue>,
    init: *const UnsafeCell<Option<*mut dyn Future<Output = ()>>>,
    work_queue: *const (),
    work_tree: *const UnsafeCell<WorkTree>,
    queue_vtable: &'static RuntimeQueueVtable,
}

impl RuntimeContext {
    fn new<WQ>(runtime: &LocalRuntime<WQ>) -> Self
    where
        WQ: WorkQueue + ?Sized,
    {
        Self {
            bar: &runtime.bar,
            gc_queue: &runtime.gc_queue,
            init: &runtime.init,
            work_queue: runtime.work_queue.get().cast(),
            work_tree: &runtime.work_tree,
            queue_vtable: &WQ::VTABLE,
        }
    }

    #[inline]
    fn is_same_runtime(self, other: Self) -> bool {
        self.work_tree == other.work_tree
    }

    #[inline]
    fn current_work_id(self) -> WorkId {
        self.with_bar(|bar| bar.context.work_id())
    }

    #[inline]
    fn with_bar<F, R>(self, f: F) -> R
    where
        F: FnOnce(&GuestRegisterBar) -> R,
        R: 'static,
    {
        // SAFETY: The origin runtime outlives this active context.
        f(unsafe { self.bar.as_ref_unchecked().as_ref_unchecked() })
    }

    #[inline]
    fn with_bar_mut<F, R>(self, f: F) -> R
    where
        F: FnOnce(&mut GuestRegisterBar) -> R,
        R: 'static,
    {
        // SAFETY: Runtime execution is serialized on its owner thread.
        f(unsafe { self.bar.as_ref_unchecked().as_mut_unchecked() })
    }

    #[inline]
    fn with_gc_queue_mut<F, R>(self, f: F) -> R
    where
        F: FnOnce(&mut GarbageQueue) -> R,
        R: 'static,
    {
        // SAFETY: Runtime execution is serialized on its owner thread.
        f(unsafe { self.gc_queue.as_ref_unchecked().as_mut_unchecked() })
    }

    #[inline]
    fn with_init<F>(self, f: F) -> Poll<()>
    where
        F: FnOnce(&mut dyn Future<Output = ()>) -> Poll<()>,
    {
        // SAFETY: Runtime execution is serialized on its owner thread.
        match unsafe { *self.init.as_ref_unchecked().as_mut_unchecked() } {
            // SAFETY: The handle is pinned in `block_on_inner`.
            Some(handle) => unsafe { f(handle.as_mut_unchecked()) },
            None => Poll::Pending,
        }
    }

    #[inline]
    fn with_work_tree<F, R>(self, f: F) -> R
    where
        F: FnOnce(&WorkTree) -> R,
        R: 'static,
    {
        // SAFETY: The origin runtime outlives this active context.
        f(unsafe { self.work_tree.as_ref_unchecked().as_ref_unchecked() })
    }

    #[inline]
    fn with_work_tree_mut<F, R>(self, f: F) -> R
    where
        F: FnOnce(&mut WorkTree) -> R,
        R: 'static,
    {
        // SAFETY: Runtime execution is serialized on its owner thread.
        f(unsafe { self.work_tree.as_ref_unchecked().as_mut_unchecked() })
    }

    #[inline]
    fn queue_dequeue(self) -> Option<WorkId> {
        // SAFETY: The vtable is paired with the actual queue type.
        unsafe { (self.queue_vtable.dequeue)(self.work_queue) }
    }

    #[inline]
    unsafe fn queue_enqueue(self, id: WorkId) {
        // SAFETY: The vtable is paired with the actual queue type and the
        // caller reserved capacity.
        unsafe { (self.queue_vtable.enqueue)(self.work_queue, id) }
    }

    #[inline]
    fn queue_is_empty(self) -> bool {
        // SAFETY: The vtable is paired with the actual queue type.
        unsafe { (self.queue_vtable.is_empty)(self.work_queue) }
    }

    #[inline]
    fn queue_len(self) -> RawWorkId {
        // SAFETY: The vtable is paired with the actual queue type.
        unsafe { (self.queue_vtable.len)(self.work_queue) }
    }

    #[inline]
    unsafe fn enter_to_init(self) {
        self.with_bar_mut(|bar| {
            let mut context = ContextRegisterBar::new_static();
            context.set_work_id(LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT);
            bar.set(context)
        })
    }

    fn register_guard(self, context: ContextRegisterBar) -> RegisterGuard {
        let previous = self.with_bar(|bar| *bar);
        self.with_bar_mut(|bar| bar.set(context));
        RegisterGuard {
            active: true,
            bar: self.bar,
            previous,
        }
    }

    fn poll_work(self, work: WorkCall, blocking: bool) -> WorkState {
        let mut guard = self.register_guard(work.context());
        let waker = super::waker::current_waker();
        let mut cx = Context::from_waker(waker);
        // SAFETY: The work table retains the matching polling slot.
        let state = unsafe { work.poll(&mut cx, blocking) };
        guard.preserve();
        state
    }

    fn spawn_work(self, work: super::work::WorkBuilder) -> Option<WorkId> {
        let parent = self.current_work_id();
        let Some(insertion) =
            self.with_work_tree(|tree| tree.admit_insert(parent))
        else {
            drop(work.build());
            return None;
        };
        let inserted = self
            .with_work_tree_mut(|tree| tree.insert_admitted(insertion, work));
        // SAFETY: The newly inserted work is absent from the queue.
        unsafe { self.queue_enqueue(inserted.slot) };
        Some(inserted.id)
    }

    fn spawn_local_inner<F>(self, future: F) -> Option<WorkId>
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
            type Output = ();

            #[inline]
            fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                self.project().future.poll(cx)
            }
        }

        impl<F> WorkHandle for SpawnedFuture<F> where F: Future<Output = ()> {}

        self.spawn_work(Work::new_builder(SpawnedFuture { future }).spawn())
    }

    fn spawn_local_work_inner<F>(self, future: F) -> Option<WorkId>
    where
        F: WorkHandle + 'static,
    {
        self.spawn_work(Work::new_builder(future).spawn())
    }

    fn spawn_local_module_inner<M>(self, module: M) -> Result<WorkId>
    where
        M: WorkModule + 'static,
    {
        let work = Work::new_builder(module).spawn();
        let parent = LocalRuntime::<DefaultWorkQueue>::WORK_ID_RUNTIME;
        let Some(insertion) =
            self.with_work_tree(|tree| tree.admit_insert(parent))
        else {
            drop(work.build());
            crate::error::bail!(OutOfMemory, "too many works")
        };
        let inserted = self
            .with_work_tree_mut(|tree| tree.insert_admitted(insertion, work));

        let work = self
            .with_work_tree_mut(|tree| tree.begin_call(inserted.slot))
            .expect("missing module work");
        let mut handoff = WorkCallGuard::new(self, inserted.slot);
        let result = {
            let _register = self.register_guard(work.context());
            // SAFETY: The module's concrete type matches the new handle.
            unsafe { work.start::<M>() }
        };
        self.with_work_tree_mut(|tree| tree.cancel_call(inserted.slot));
        handoff.disarm();

        if let Err(error) = result {
            let prepared = self
                .with_work_tree_mut(|tree| tree.prepare_cancel(inserted.slot))
                .expect("failed to seal rejected module");
            self.cancel_prepared(prepared);
            return Err(error);
        }

        // SAFETY: The started module is absent from the queue.
        unsafe { self.queue_enqueue(inserted.slot) };
        Ok(inserted.id)
    }

    fn spawn_local_work_init(
        self,
        handle: *mut dyn Future<Output = ()>,
    ) -> Option<WorkId> {
        // SAFETY: Only one blocking `init` future can be installed.
        unsafe {
            let init = self.init.as_ref_unchecked().as_mut_unchecked();
            if init.is_some() {
                return None;
            }
            *init = Some(handle)
        }
        let id = LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT;
        self.with_work_tree_mut(|tree| {
            // SAFETY: The builtin init work exists and is live while idle.
            unsafe { tree.get(id).expect("missing `init` work") }.reset()
        });
        // SAFETY: The reset init work is absent from the queue.
        unsafe { self.queue_enqueue(id) };
        Some(id)
    }

    unsafe fn block_on_inner<F>(self, future: F) -> F::Output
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

            fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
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

        let mut ret = None;
        let mut future = {
            // SAFETY: The erased lifetime is bounded by this function.
            let ret = unsafe { super::utils::erase_lifetime_mut(&mut ret) };
            BlockedFuture { future, ret }
        };
        // SAFETY: The pointer remains pinned until completion below.
        let handle = unsafe {
            mem::transmute::<
                &mut dyn Future<Output = ()>,
                *mut dyn Future<Output = ()>,
            >(&mut future)
        };
        self.spawn_local_work_init(handle)
            .expect("cannot call over another `block_on`");
        while ret.is_none() {
            // SAFETY: The runtime is entered for the whole loop.
            unsafe { self.poll_unchecked() }
        }
        drop(future);
        // SAFETY: The blocking work cannot be aborted.
        unsafe { ret.unwrap_unchecked() }
    }

    fn finish_child_lease(
        self,
        lease: &WorkLease,
        cancelled: bool,
        validate_parent: bool,
    ) -> ::core::result::Result<(), ChildLeaseError> {
        if lease.is_finished() {
            return Ok(());
        }
        if validate_parent
            && !self.with_work_tree(|tree| {
                tree.is_internal_id(self.current_work_id(), lease.parent)
            })
        {
            return Err(ChildLeaseError::ParentMismatch);
        }
        let prepared = self
            .with_work_tree_mut(|tree| tree.prepare_lease(lease, cancelled))
            .map_err(ChildLeaseError::from)?;
        let Some(prepared) = prepared else {
            return Ok(());
        };
        let mut batch = ClosingBatch::new(self, prepared.closing);
        if prepared.scrub {
            self.scrub_batch(&batch)
        }
        while let Some(closing) = batch.take_first() {
            let mut guard = ClosingGuard::new(self, closing);
            if guard.finish(lease.slot, cancelled).is_pending() {
                guard.preserve();
                batch.preserve();
                return Err(ChildLeaseError::TerminationPending);
            }
        }
        batch.disarm();
        Ok(())
    }

    fn scrub_batch(self, batch: &ClosingBatch) {
        let len = self.queue_len().to_usize();
        for _ in 0..len {
            let Some(id) = self.queue_dequeue() else {
                break;
            };
            if !batch.contains(id) {
                // SAFETY: One entry was removed from this queue.
                unsafe { self.queue_enqueue(id) }
            }
        }
        let len = self.with_gc_queue_mut(|queue| queue.len());
        for _ in 0..len {
            let id = self.with_gc_queue_mut(|queue| queue.dequeue());
            let Some(id) = id else {
                break;
            };
            if !batch.contains(id) {
                self.with_gc_queue_mut(|queue| queue.enqueue(id))
            }
        }
    }

    fn cancel_closing(self, closing: ClosingSubtree) {
        let mut guard = ClosingGuard::new(self, closing);
        let result = guard.finish(guard.target(), true);
        debug_assert!(result.is_ready())
    }

    fn cancel_prepared(self, prepared: PreparedLease) {
        let mut batch = ClosingBatch::new(self, prepared.closing);
        if prepared.scrub {
            self.scrub_batch(&batch)
        }
        while let Some(closing) = batch.take_first() {
            self.cancel_closing(closing)
        }
        batch.disarm()
    }

    fn drop_detached_work(self, work: DetachedWork, quarantine: bool) {
        let context = unsafe { Pin::new_unchecked(&work.work) }.context();
        let register = self.register_guard(context);
        self.drop_detached_work_registered(work, quarantine);
        drop(register)
    }

    /// Drops a detached work while its register context is already active.
    fn drop_detached_work_registered(
        self,
        work: DetachedWork,
        quarantine: bool,
    ) {
        let finalizer = NodeFinalizer::new(self, work.id, quarantine);
        drop(work.work);
        finalizer.finish()
    }

    fn drop_plain_detached_work_registered(self, work: DetachedWork) {
        let finalizer = PlainNodeFinalizer::new(self, work.id);
        drop(work.work);
        finalizer.finish()
    }

    fn terminate_detached_work(
        self,
        work: &mut DetachedWork,
        cancelled: bool,
    ) -> Poll<()> {
        if work.terminated {
            return Poll::Ready(());
        }
        let context = unsafe { Pin::new_unchecked(&work.work) }.context();
        let _register = self.register_guard(context);
        if cancelled {
            // SAFETY: The detached work is not moved during this call.
            unsafe { Pin::new_unchecked(&work.work).abort() }
        }
        loop {
            if work.work.terminate().is_ready() {
                work.terminated = true;
                return Poll::Ready(());
            }
            if !cancelled {
                return Poll::Pending;
            }
            ::core::hint::spin_loop()
        }
    }

    fn dispatch_wake(self, token: &WakeTokenRef) {
        if !self.with_work_tree(|tree| tree.handles_wake_token(token)) {
            return;
        }
        let target = token.id();
        if self.current_work_id() == target {
            self.with_bar_mut(|bar| bar.state.wake());
            return;
        }
        let enqueue = self.with_work_tree(|tree| {
            let Some(work) = (unsafe { tree.get(target) }) else {
                return None;
            };
            if !work.is_spawned() || work.is_queued() {
                return None;
            }
            work.wake();
            tree.internal_id(target)
        });
        if let Some(target) = enqueue {
            // SAFETY: `wake` transitioned this live work to queued.
            unsafe { self.queue_enqueue(target) }
        }
    }

    fn drain_wake_inbox(self) {
        let tokens = self.with_work_tree(|tree| tree.drain_wake_inbox());
        for token in tokens {
            token.release();
            self.dispatch_wake(&token)
        }
    }

    #[cfg_attr(feature = "tracing-debug", ::tracing::instrument(
        name = "sched",
        level = tracing::Level::INFO,
        skip(self),
    ))]
    unsafe fn poll_work_spawned_core(
        self,
        id: WorkId,
        blocking: bool,
    ) -> WorkPollAction {
        #[cfg(feature = "tracing-debug")]
        ::tracing::debug!("entered");

        let work = match self.with_work_tree_mut(|tree| tree.begin_poll(id)) {
            Some(work) => work,
            None => cfg_select! {
                debug_assertions => panic!("dead work in queue: {id}"),
                _ => return WorkPollAction::None,
            },
        };
        let state = self.poll_work(work, blocking);
        #[cfg(feature = "tracing-debug")]
        match &state {
            WorkState::Pending => ::tracing::debug!("pending"),
            WorkState::Yield => ::tracing::debug!("yield"),
            WorkState::Ready => ::tracing::debug!("ready"),
        }
        let action =
            self.with_work_tree_mut(|tree| tree.finish_poll(id, state));
        action
    }

    #[inline(always)]
    unsafe fn poll_work_spawned_plain_core(
        self,
        id: WorkId,
        blocking: bool,
    ) -> WorkPollAction {
        let work =
            match self.with_work_tree_mut(|tree| tree.begin_plain_poll(id)) {
                Some(work) => work,
                None => cfg_select! {
                    debug_assertions => panic!("dead work in queue: {id}"),
                    _ => return WorkPollAction::None,
                },
            };
        let state = self.poll_work(work, blocking);
        self.with_work_tree_mut(|tree| tree.finish_plain_poll(id, state))
    }

    #[inline]
    unsafe fn poll_work_spawned(self, id: WorkId, blocking: bool) {
        let action = unsafe { self.poll_work_spawned_core(id, blocking) };
        match action {
            WorkPollAction::Queue => {
                // SAFETY: `wake` transitioned this work to queued.
                unsafe { self.queue_enqueue(id) }
            }
            WorkPollAction::Garbage => {
                self.with_gc_queue_mut(|queue| queue.enqueue(id))
            }
            WorkPollAction::None => {}
        }
    }

    fn collect_garbage_core(self, id: WorkId) -> Option<WorkId> {
        let parent = self.with_work_tree(|tree| tree.parent_internal(id));
        let Some(work) =
            self.with_work_tree_mut(|tree| tree.begin_leaf_call(id))
        else {
            if self.with_work_tree(|tree| {
                unsafe { tree.get_internal(id) }.is_some()
                    && !tree.has_complete_descendant(id)
            }) {
                self.with_gc_queue_mut(|queue| queue.enqueue(id))
            }
            return None;
        };
        let mut register = self.register_guard(work.context());
        if work.terminate().is_pending() {
            register.preserve();
            drop(register);
            self.with_gc_queue_mut(|queue| queue.enqueue(id));
            return None;
        }
        if id == LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT {
            register.preserve();
            drop(register);
            return None;
        }
        let Some(work) =
            self.with_work_tree_mut(|tree| tree.seal_polled_leaf(id))
        else {
            register.preserve();
            drop(register);
            self.with_gc_queue_mut(|queue| queue.enqueue(id));
            return None;
        };
        self.drop_detached_work_registered(work, true);
        register.preserve();
        drop(register);
        parent
    }

    fn collect_garbage_plain_core(self, id: WorkId) -> Option<WorkId> {
        let Some((work, parent)) =
            self.with_work_tree_mut(|tree| tree.begin_plain_leaf_call(id))
        else {
            if self.with_work_tree(|tree| unsafe {
                tree.get_internal(id).is_some()
            }) {
                self.with_gc_queue_mut(|queue| queue.enqueue(id))
            }
            return None;
        };
        let mut register = self.register_guard(work.context());
        if work.terminate().is_pending() {
            register.preserve();
            drop(register);
            self.with_gc_queue_mut(|queue| queue.enqueue(id));
            return None;
        }
        if id == LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT {
            register.preserve();
            drop(register);
            return None;
        }
        let work = self.with_work_tree_mut(|tree| tree.seal_polled_leaf(id));
        let Some(work) = work else {
            register.preserve();
            drop(register);
            self.with_gc_queue_mut(|queue| queue.enqueue(id));
            return None;
        };
        self.drop_plain_detached_work_registered(work);
        register.preserve();
        drop(register);
        parent
    }

    #[inline]
    fn wake_parent(self, parent: WorkId) -> bool {
        self.with_work_tree(|tree| {
            let Some(parent) = (unsafe { tree.get_internal(parent) }) else {
                return false;
            };
            if !parent.is_spawned() || parent.is_queued() {
                return false;
            }
            parent.wake();
            true
        })
    }

    #[inline]
    fn collect_garbage(self, id: WorkId) {
        if let Some(parent) = self.collect_garbage_core(id)
            && self.wake_parent(parent)
        {
            // SAFETY: `wake` transitioned the parent to queued.
            unsafe { self.queue_enqueue(parent) }
        }
    }

    #[track_caller]
    unsafe fn poll_unchecked(self) {
        let has_wake_inbox = self.with_work_tree(WorkTree::has_wake_inbox);
        if has_wake_inbox {
            self.drain_wake_inbox()
        }
        let len = self.queue_len();
        if len > RawWorkId::ONE {
            for _ in 0..len {
                let Some(id) = self.queue_dequeue() else {
                    break;
                };
                let blocking = self.queue_is_empty();
                unsafe { self.poll_work_spawned(id, blocking) }
            }
        } else if let Some(id) = self.queue_dequeue() {
            unsafe { self.poll_work_spawned(id, true) }
        } else {
            #[cfg(debug_assertions)]
            panic!("no active works")
        }

        let len = self.with_gc_queue_mut(|queue| queue.len());
        for _ in 0..len {
            let id = self.with_gc_queue_mut(|queue| queue.dequeue());
            let Some(id) = id else {
                break;
            };
            self.collect_garbage(id)
        }
        if has_wake_inbox {
            self.drain_wake_inbox()
        }
    }

    fn shutdown(self) {
        self.with_work_tree_mut(WorkTree::begin_shutdown);
        let tokens = self.with_work_tree_mut(|tree| tree.close_wake_inbox());
        for token in tokens {
            token.release()
        }

        let prepared =
            self.with_work_tree_mut(|tree| tree.prepare_shutdown_leases());
        let mut leased = ClosingBatch::new(self, prepared.closing);
        if prepared.scrub {
            self.scrub_batch(&leased)
        }
        while let Some(closing) = leased.take_first() {
            self.cancel_closing(closing)
        }
        leased.disarm();

        while let Some(work) =
            self.with_work_tree_mut(WorkTree::take_shutdown_leaf)
        {
            // SAFETY: The detached work is not moved during this call.
            unsafe { Pin::new_unchecked(&work.work).abort() };
            self.drop_detached_work(work, false)
        }
    }
}

#[thread_local]
static LOCAL_RUNTIME: LocalRuntimeRef = LocalRuntimeRef::new();

struct LocalRuntimeRef(UnsafeCell<Option<RuntimeContext>>);

impl LocalRuntimeRef {
    #[inline]
    const fn new() -> Self {
        Self(UnsafeCell::new(None))
    }

    #[inline]
    fn is_running(&self) -> bool {
        // SAFETY: This state is genuinely thread-local.
        unsafe { self.0.as_ref_unchecked().is_some() }
    }

    #[inline]
    fn try_with<F, R>(&self, f: F) -> Option<R>
    where
        F: FnOnce(RuntimeContext) -> R,
    {
        // SAFETY: This state is genuinely thread-local.
        unsafe { (*self.0.get()).map(f) }
    }

    #[inline]
    #[track_caller]
    unsafe fn enter<'a>(
        &self,
        context: RuntimeContext,
    ) -> LocalRuntimeGuard<'a> {
        // SAFETY: This state is genuinely thread-local.
        let current = unsafe { self.0.as_mut_unchecked() };
        assert!(current.is_none(), "cannot call over another `runtime`");
        *current = Some(context);
        LocalRuntimeGuard {
            _private: PhantomData,
        }
    }

    #[inline]
    #[track_caller]
    unsafe fn exit(&self) {
        // SAFETY: This state is genuinely thread-local.
        let current = unsafe { self.0.as_mut_unchecked() };
        assert!(current.is_some(), "cannot call outside of `runtime`");
        *current = None
    }

    #[inline]
    fn replace(
        &self,
        context: Option<RuntimeContext>,
    ) -> Option<RuntimeContext> {
        // SAFETY: This state is genuinely thread-local.
        mem::replace(unsafe { self.0.as_mut_unchecked() }, context)
    }

    #[inline]
    #[track_caller]
    fn with<F, R>(&self, f: F) -> R
    where
        F: FnOnce(RuntimeContext) -> R,
    {
        self.try_with(f).expect("cannot call outside of `runtime`")
    }
}

/// A guard for one entered thread-local runtime.
pub struct LocalRuntimeGuard<'a> {
    _private: PhantomData<(&'a mut (), Rc<()>)>,
}

impl Drop for LocalRuntimeGuard<'_> {
    fn drop(&mut self) {
        // SAFETY: This guard owns the active TLS entry.
        unsafe { LOCAL_RUNTIME.exit() }
    }
}

struct RegisterGuard {
    active: bool,
    bar: *const UnsafeCell<GuestRegisterBar>,
    previous: GuestRegisterBar,
}

impl RegisterGuard {
    #[inline]
    fn preserve(&mut self) {
        self.active = false
    }
}

impl Drop for RegisterGuard {
    fn drop(&mut self) {
        if self.active {
            let previous = self.previous;
            // SAFETY: The guard cannot outlive its origin runtime.
            *unsafe { self.bar.as_ref_unchecked().as_mut_unchecked() } =
                previous
        }
    }
}

struct OriginRuntimeGuard {
    context: RuntimeContext,
    previous_bar: GuestRegisterBar,
    previous_runtime: Option<RuntimeContext>,
}

impl OriginRuntimeGuard {
    fn enter(context: RuntimeContext, parent: ContextRegisterBar) -> Self {
        let previous_runtime = LOCAL_RUNTIME.replace(Some(context));
        let previous_bar = context.with_bar(|bar| *bar);
        context.with_bar_mut(|bar| bar.set(parent));
        Self {
            context,
            previous_bar,
            previous_runtime,
        }
    }
}

impl Drop for OriginRuntimeGuard {
    fn drop(&mut self) {
        let previous = self.previous_bar;
        self.context.with_bar_mut(|bar| *bar = previous);
        LOCAL_RUNTIME.replace(self.previous_runtime);
    }
}

struct RuntimeShutdownGuard {
    complete: bool,
    context: RuntimeContext,
    _origin: OriginRuntimeGuard,
}

impl RuntimeShutdownGuard {
    fn new(context: RuntimeContext) -> Self {
        let current = context.with_bar(|bar| bar.context);
        Self {
            complete: false,
            context,
            _origin: OriginRuntimeGuard::enter(context, current),
        }
    }

    fn finish(mut self) {
        self.context.shutdown();
        self.complete = true
    }
}

impl Drop for RuntimeShutdownGuard {
    fn drop(&mut self) {
        if !self.complete {
            self.context.shutdown()
        }
    }
}

struct WorkCallGuard {
    active: bool,
    id: WorkId,
    work_tree: *const UnsafeCell<WorkTree>,
}

impl WorkCallGuard {
    fn new(context: RuntimeContext, id: WorkId) -> Self {
        Self {
            active: true,
            id,
            work_tree: context.work_tree,
        }
    }

    fn disarm(&mut self) {
        self.active = false
    }
}

impl Drop for WorkCallGuard {
    fn drop(&mut self) {
        if self.active {
            // SAFETY: The guard cannot outlive its origin runtime.
            unsafe { self.work_tree.as_ref_unchecked().as_mut_unchecked() }
                .cancel_call(self.id)
        }
    }
}

struct NodeFinalizer {
    id: WorkId,
    quarantine: bool,
    finished: bool,
    work_tree: *const UnsafeCell<WorkTree>,
}

struct PlainNodeFinalizer {
    id: WorkId,
    finished: bool,
    work_tree: *const UnsafeCell<WorkTree>,
}

impl PlainNodeFinalizer {
    #[inline]
    fn new(context: RuntimeContext, id: WorkId) -> Self {
        Self {
            id,
            finished: false,
            work_tree: context.work_tree,
        }
    }

    #[inline]
    fn finish(mut self) {
        // SAFETY: The finalizer cannot outlive its origin runtime.
        let tree =
            unsafe { self.work_tree.as_ref_unchecked().as_mut_unchecked() };
        if tree.is_plain() {
            tree.finish_plain_closing_leaf(self.id);
        } else {
            tree.finish_dropped_leaf(self.id, true);
        }
        self.finished = true
    }
}

impl Drop for PlainNodeFinalizer {
    fn drop(&mut self) {
        if !self.finished {
            // SAFETY: The finalizer cannot outlive its origin runtime.
            let tree =
                unsafe { self.work_tree.as_ref_unchecked().as_mut_unchecked() };
            if tree.is_plain() {
                tree.finish_plain_closing_leaf(self.id);
            } else {
                tree.finish_dropped_leaf(self.id, true);
            }
            self.finished = true
        }
    }
}

impl NodeFinalizer {
    fn new(context: RuntimeContext, id: WorkId, quarantine: bool) -> Self {
        Self {
            id,
            quarantine,
            finished: false,
            work_tree: context.work_tree,
        }
    }

    fn finish(mut self) {
        // SAFETY: The finalizer cannot outlive its origin runtime.
        unsafe { self.work_tree.as_ref_unchecked().as_mut_unchecked() }
            .finish_dropped_leaf(self.id, self.quarantine);
        self.finished = true
    }
}

impl Drop for NodeFinalizer {
    fn drop(&mut self) {
        if !self.finished {
            // SAFETY: The finalizer cannot outlive its origin runtime.
            unsafe { self.work_tree.as_ref_unchecked().as_mut_unchecked() }
                .finish_dropped_leaf(self.id, self.quarantine);
            self.finished = true
        }
    }
}

struct ClosingGuard {
    context: RuntimeContext,
    closing: Option<ClosingSubtree>,
}

impl ClosingGuard {
    fn new(context: RuntimeContext, closing: ClosingSubtree) -> Self {
        Self {
            context,
            closing: Some(closing),
        }
    }

    fn target(&self) -> WorkId {
        self.closing.as_ref().unwrap().target
    }

    fn finish(&mut self, target: WorkId, cancelled: bool) -> Poll<()> {
        loop {
            let closing = self.closing.as_mut().unwrap();
            let Some(work) = closing.last_mut() else {
                self.closing = None;
                return Poll::Ready(());
            };
            if !work.terminated {
                let cancelling = cancelled || work.id != target;
                if self
                    .context
                    .terminate_detached_work(work, cancelling)
                    .is_pending()
                {
                    return Poll::Pending;
                }
            }
            let work = closing.pop().unwrap();
            self.context.drop_detached_work(work, false)
        }
    }

    fn preserve(&mut self) {
        let closing = self.closing.take().unwrap();
        self.context
            .with_work_tree_mut(|tree| tree.preserve_pending(closing))
    }
}

impl Drop for ClosingGuard {
    fn drop(&mut self) {
        let Some(mut closing) = self.closing.take() else {
            return;
        };
        while let Some(mut work) = closing.pop() {
            let terminated =
                self.context.terminate_detached_work(&mut work, true);
            debug_assert!(terminated.is_ready());
            self.context.drop_detached_work(work, false)
        }
    }
}

struct ClosingBatch {
    context: RuntimeContext,
    closing: Option<alloc::vec::Vec<ClosingSubtree>>,
}

impl ClosingBatch {
    fn new(
        context: RuntimeContext,
        closing: alloc::vec::Vec<ClosingSubtree>,
    ) -> Self {
        Self {
            context,
            closing: Some(closing),
        }
    }

    fn contains(&self, id: WorkId) -> bool {
        self.closing
            .as_ref()
            .unwrap()
            .iter()
            .any(|closing| closing.contains(id))
    }

    fn take_first(&mut self) -> Option<ClosingSubtree> {
        let closing = self.closing.as_mut().unwrap();
        if closing.is_empty() {
            None
        } else {
            Some(closing.remove(0))
        }
    }

    fn preserve(&mut self) {
        let closing = self.closing.take().unwrap();
        for closing in closing {
            self.context
                .with_work_tree_mut(|tree| tree.preserve_pending(closing))
        }
    }

    fn disarm(&mut self) {
        self.closing = None
    }
}

impl Drop for ClosingBatch {
    fn drop(&mut self) {
        let Some(closing) = self.closing.take() else {
            return;
        };
        for closing in closing {
            drop(ClosingGuard::new(self.context, closing))
        }
    }
}

/// An error returned while acquiring or finishing a [`ChildLease`].
#[derive(Copy, Debug, PartialEq, Eq)]
#[derive_const(Clone)]
#[non_exhaustive]
pub enum ChildLeaseError {
    AlreadyLeased,
    GenerationExhausted,
    Ineligible,
    Missing,
    Nil,
    NotDirectChild,
    NotTerminated,
    ParentMismatch,
    RuntimeMismatch,
    RuntimeNotRunning,
    StaleGeneration,
    TerminationPending,
}

impl fmt::Display for ChildLeaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::AlreadyLeased => "the child already has an active lease",
            Self::GenerationExhausted => {
                "the runtime exhausted child lease generations"
            }
            Self::Ineligible => {
                "the child has already executed or exposed runtime state"
            }
            Self::Missing => "the child work does not exist",
            Self::Nil => "the NIL work cannot be leased",
            Self::NotDirectChild => {
                "the work is not a direct child of the current work"
            }
            Self::NotTerminated => {
                "a natural finish requires a terminated child"
            }
            Self::ParentMismatch => {
                "the lease is not owned by the current parent work"
            }
            Self::RuntimeMismatch => "the lease belongs to a different runtime",
            Self::RuntimeNotRunning => "no runtime controls this thread",
            Self::StaleGeneration => {
                "the child lease generation is no longer current"
            }
            Self::TerminationPending => {
                "the child termination requires another finish call"
            }
        };
        f.write_str(message)
    }
}

impl ::core::error::Error for ChildLeaseError {}

impl From<WorkLeaseError> for ChildLeaseError {
    fn from(error: WorkLeaseError) -> Self {
        match error {
            WorkLeaseError::AlreadyLeased => Self::AlreadyLeased,
            WorkLeaseError::GenerationExhausted => Self::GenerationExhausted,
            WorkLeaseError::Ineligible => Self::Ineligible,
            WorkLeaseError::Missing => Self::Missing,
            WorkLeaseError::Nil => Self::Nil,
            WorkLeaseError::NotDirectChild => Self::NotDirectChild,
            WorkLeaseError::NotTerminated => Self::NotTerminated,
            WorkLeaseError::ParentMismatch => Self::ParentMismatch,
            WorkLeaseError::RuntimeMismatch => Self::RuntimeMismatch,
            WorkLeaseError::StaleGeneration => Self::StaleGeneration,
        }
    }
}

/// Exclusive authority to finish one direct child subtree.
#[must_use = "dropping a child lease synchronously cancels its subtree"]
pub struct ChildLease {
    context: ContextRegisterBar,
    origin: RuntimeContext,
    work: WorkLease,
}

impl fmt::Debug for ChildLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChildLease")
            .field("id", &self.work.id)
            .field("generation", &self.work.generation)
            .field("parent", &self.work.parent)
            .field("runtime_generation", &self.work.runtime_generation())
            .field("finished", &self.work.is_finished())
            .finish_non_exhaustive()
    }
}

impl ChildLease {
    /// Returns the rebound external ID while the lease is active.
    ///
    /// The ID passed to [`lease_child`] is invalid as soon as acquisition
    /// succeeds. Only this negative-namespace ID may be given to the owning
    /// provider and guest allocation.
    #[inline]
    pub fn id(&self) -> ::core::result::Result<WorkId, ChildLeaseError> {
        if self.work.is_active() {
            Ok(self.work.id)
        } else {
            Err(ChildLeaseError::StaleGeneration)
        }
    }

    /// Finishes the subtree without polling unrelated work.
    ///
    /// [`ChildLeaseError::TerminationPending`] leaves this lease and the
    /// detached target valid for another call. The caller must retain guest
    /// memory until a later call succeeds or cancellation is requested.
    pub fn finish(
        &mut self,
        cancelled: bool,
    ) -> ::core::result::Result<(), ChildLeaseError> {
        if self.work.is_finished() {
            return Ok(());
        }
        let current = LOCAL_RUNTIME
            .try_with(::core::convert::identity)
            .ok_or(ChildLeaseError::RuntimeNotRunning)?;
        if !current.is_same_runtime(self.origin) {
            return Err(ChildLeaseError::RuntimeMismatch);
        }
        current.finish_child_lease(&self.work, cancelled, true)
    }
}

impl Drop for ChildLease {
    fn drop(&mut self) {
        if self.work.is_finished() {
            return;
        }
        let _guard = OriginRuntimeGuard::enter(self.origin, self.context);
        while self
            .origin
            .finish_child_lease(&self.work, true, false)
            .is_err()
        {
            ::core::hint::spin_loop()
        }
    }
}

/// A universal thread-local runtime.
pub struct LocalRuntime<WQ = DefaultWorkQueue>
where
    WQ: WorkQueue + ?Sized,
{
    bar: UnsafeCell<GuestRegisterBar>,
    gc_queue: UnsafeCell<GarbageQueue>,
    init: UnsafeCell<Option<*mut dyn Future<Output = ()>>>,
    work_queue: UnsafeCell<SBox<WQ>>,
    work_tree: UnsafeCell<WorkTree>,
}

impl<WQ> crate::default::TryDefault for LocalRuntime<WQ>
where
    Error: From<WQ::Error>,
    WQ: crate::default::TryDefault + WorkQueue + 'static,
{
    fn try_default() -> Result<Self> {
        let queue = crate::default::TryDefault::try_default()?;
        LocalRuntime::new(queue)
    }
}

impl crate::default::TryDefault for LocalRuntime<dyn WorkQueue> {
    fn try_default() -> Result<Self> {
        let queue = DefaultWorkQueue::try_default()?;
        LocalRuntime::new_dyn(queue)
    }
}

impl<WQ> fmt::Debug for LocalRuntime<WQ>
where
    WQ: fmt::Debug + WorkQueue + ?Sized,
{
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
    #[inline]
    pub fn new_dyn<WQ>(queue: WQ) -> Result<Self>
    where
        WQ: WorkQueue + 'static,
    {
        Self::new_inner(SBox::new(queue) as SBox<dyn WorkQueue>)
    }
}

impl<WQ> LocalRuntime<WQ>
where
    WQ: WorkQueue + 'static,
{
    pub fn from_static(queue: &'static mut WQ) -> Result<Self> {
        Self::new_inner(SBox::from_static(queue))
    }

    #[inline]
    pub fn new(queue: WQ) -> Result<Self> {
        Self::new_inner(SBox::new(queue))
    }
}

impl LocalRuntime {
    #[inline]
    fn queue_dequeue_default(&self) -> Option<WorkId> {
        let queue = unsafe {
            Pin::new_unchecked(&mut **self.work_queue.as_mut_unchecked())
        };
        queue.dequeue()
    }

    #[inline]
    unsafe fn queue_enqueue_default(&self, id: WorkId) {
        let queue = unsafe {
            Pin::new_unchecked(&mut **self.work_queue.as_mut_unchecked())
        };
        unsafe { queue.enqueue_unchecked(id) }
    }

    #[inline]
    fn queue_is_empty_default(&self) -> bool {
        unsafe { &**self.work_queue.as_ref_unchecked() }.is_empty()
    }

    #[inline]
    fn queue_len_default(&self) -> RawWorkId {
        unsafe { &**self.work_queue.as_ref_unchecked() }.len()
    }

    #[track_caller]
    unsafe fn poll_unchecked_default(&self, context: RuntimeContext) {
        let has_wake_inbox = context.with_work_tree(WorkTree::has_wake_inbox);
        if has_wake_inbox {
            context.drain_wake_inbox()
        }
        let len = self.queue_len_default();
        if len > RawWorkId::ONE {
            for _ in 0..len {
                let Some(id) = self.queue_dequeue_default() else {
                    break;
                };
                let blocking = self.queue_is_empty_default();
                let plain = context.with_work_tree(WorkTree::is_plain);
                let action = if plain {
                    unsafe {
                        context.poll_work_spawned_plain_core(id, blocking)
                    }
                } else {
                    unsafe { context.poll_work_spawned_core(id, blocking) }
                };
                match action {
                    WorkPollAction::Queue => unsafe {
                        self.queue_enqueue_default(id)
                    },
                    WorkPollAction::Garbage => {
                        context.with_gc_queue_mut(|queue| queue.enqueue(id))
                    }
                    WorkPollAction::None => {}
                }
            }
        } else if let Some(id) = self.queue_dequeue_default() {
            let plain = context.with_work_tree(WorkTree::is_plain);
            let action = if plain {
                unsafe { context.poll_work_spawned_plain_core(id, true) }
            } else {
                unsafe { context.poll_work_spawned_core(id, true) }
            };
            match action {
                WorkPollAction::Queue => unsafe {
                    self.queue_enqueue_default(id)
                },
                WorkPollAction::Garbage => {
                    context.with_gc_queue_mut(|queue| queue.enqueue(id))
                }
                WorkPollAction::None => {}
            }
        } else {
            #[cfg(debug_assertions)]
            panic!("no active works")
        }

        let len = context.with_gc_queue_mut(|queue| queue.len());
        let mut previous_parent = None;
        for _ in 0..len {
            let id = context.with_gc_queue_mut(|queue| queue.dequeue());
            let Some(id) = id else {
                break;
            };
            let plain = context.with_work_tree(WorkTree::is_plain);
            let parent = if plain {
                context.collect_garbage_plain_core(id)
            } else {
                context.collect_garbage_core(id)
            };
            if let Some(parent) = parent
                && previous_parent != Some(parent)
            {
                if context.wake_parent(parent) {
                    unsafe { self.queue_enqueue_default(parent) }
                }
                previous_parent = Some(parent)
            }
        }
        if has_wake_inbox {
            context.drain_wake_inbox()
        }
    }

    #[track_caller]
    pub fn block_on<F>(&self, future: F) -> F::Output
    where
        F: Future,
    {
        let guard = unsafe { self.enter_unchecked() };
        let output = unsafe { self.context().block_on_inner(future) };
        drop(guard);
        output
    }

    #[inline]
    #[track_caller]
    pub unsafe fn block_on_over_guard<F>(future: F) -> F::Output
    where
        F: Future + 'static,
    {
        LOCAL_RUNTIME.with(|context| unsafe { context.block_on_inner(future) })
    }

    #[inline]
    #[track_caller]
    pub fn enter(&self) -> LocalRuntimeGuard<'_> {
        unsafe {
            self.context().enter_to_init();
            self.enter_unchecked()
        }
    }

    #[inline]
    pub fn poll(&self) {
        let context = self.context();
        let guard = unsafe { LOCAL_RUNTIME.enter(context) };
        unsafe { self.poll_unchecked_default(context) };
        drop(guard)
    }

    #[inline]
    pub unsafe fn poll_over_guard() {
        LOCAL_RUNTIME.with(|context| unsafe {
            context.poll_unchecked();
            context.enter_to_init()
        })
    }

    #[inline]
    pub fn spawn_local<F>(&mut self, future: F) -> Option<WorkId>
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
            type Output = ();

            #[inline]
            fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                self.project().future.poll(cx)
            }
        }

        impl<F> WorkHandle for SpawnedFuture<F> where F: Future<Output = ()> {}

        let work = Work::new_builder(SpawnedFuture { future }).spawn();
        let inserted = unsafe { self.work_tree.as_mut_unchecked() }
            .insert_plain_init(work);
        let id = match inserted {
            Ok(inserted) => {
                unsafe { self.queue_enqueue_default(inserted.slot) };
                Some(inserted.id)
            }
            Err(work) => {
                let context = self.context();
                unsafe { context.enter_to_init() };
                let guard = unsafe { LOCAL_RUNTIME.enter(context) };
                drop(work);
                drop(guard);
                None
            }
        };
        id
    }

    #[inline]
    pub fn spawn_local_module<M>(&mut self, module: M) -> Result<WorkId>
    where
        M: WorkModule + 'static,
    {
        let guard = self.enter();
        let id = self.context().spawn_local_module_inner(module);
        drop(guard);
        id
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
    fn context(&self) -> RuntimeContext {
        RuntimeContext::new(self)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == Self::NUM_BUILTIN_WORKS
    }

    #[inline]
    pub fn len(&self) -> RawWorkId {
        self.context().with_work_tree(WorkTree::len)
    }

    #[inline]
    #[track_caller]
    unsafe fn enter_unchecked<'a>(&self) -> LocalRuntimeGuard<'a> {
        unsafe { LOCAL_RUNTIME.enter(self.context()) }
    }

    fn new_inner(queue: SBox<WQ>) -> Result<Self> {
        #[derive(Debug)]
        struct Idle;
        impl Future for Idle {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
                Poll::Pending
            }
        }
        impl WorkHandle for Idle {}

        #[derive(Debug)]
        struct Init;
        impl Future for Init {
            type Output = ();
            fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                LOCAL_RUNTIME.with(|context| {
                    let poll = context.with_init(|handle| unsafe {
                        Pin::new_unchecked(handle).poll(cx)
                    });
                    if poll.is_ready() {
                        // SAFETY: The init work has completed.
                        unsafe {
                            *context
                                .init
                                .as_ref_unchecked()
                                .as_mut_unchecked() = None
                        }
                    }
                    poll
                })
            }
        }
        impl WorkHandle for Init {}

        #[derive(Debug)]
        struct Runtime;
        impl Future for Runtime {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
                Poll::Pending
            }
        }
        impl WorkHandle for Runtime {}

        let mut tree = WorkTree::default();
        let handle = &mut Idle as *mut dyn WorkHandle;
        let parent = tree
            .insert(Self::WORK_ID_IDLE, Work::new_builder_static(handle))
            .expect("failed to spawn an `idle` work")
            .id;
        debug_assert_eq!(parent, Self::WORK_ID_IDLE);

        let handle = &mut Init as *mut dyn WorkHandle;
        let id = tree
            .insert(parent, Work::new_builder_static(handle).spawn())
            .expect("failed to spawn an `init` work")
            .id;
        debug_assert_eq!(id, Self::WORK_ID_INIT);

        let handle = &mut Runtime as *mut dyn WorkHandle;
        let id = tree
            .insert(parent, Work::new_builder_static(handle))
            .expect("failed to spawn a `runtime` work")
            .id;
        debug_assert_eq!(id, Self::WORK_ID_RUNTIME);
        debug_assert_eq!(tree.len(), Self::NUM_BUILTIN_WORKS);

        Ok(Self {
            bar: Default::default(),
            gc_queue: Default::default(),
            init: Default::default(),
            work_queue: UnsafeCell::new(queue),
            work_tree: UnsafeCell::new(tree),
        })
    }
}

impl<WQ> Drop for LocalRuntime<WQ>
where
    WQ: WorkQueue + ?Sized,
{
    fn drop(&mut self) {
        let context = RuntimeContext::new(self);
        RuntimeShutdownGuard::new(context).finish()
    }
}

/// Forces the runtime to be activated.
#[inline]
#[track_caller]
pub fn assert_running() {
    LOCAL_RUNTIME.with(|_| ())
}

/// Returns `true` if a runtime currently controls this thread.
#[inline]
pub fn is_running() -> bool {
    LOCAL_RUNTIME.is_running()
}

/// Acquires cleanup authority for a direct child of the current work.
///
/// # Safety
///
/// The provider must acquire the lease immediately after receiving a non-NIL
/// child, before that child can be polled or publish a waker or raw ID. The
/// successful acquisition invalidates the original positive ID; the provider
/// must replace it with [`ChildLease::id`] before the guest can observe it. The
/// origin runtime must stay alive, address-stable, entered only on this thread,
/// and outlive the returned token. The token must not be forgotten, must stay
/// with its direct parent, and must never be moved into its target or a
/// descendant. The target and every present or future descendant must keep
/// all `WorkId`/raw-ID,
/// callback, stream, channel, global, guest, and external-registration copies
/// inside the provider, fixed guest allocation, and parent-work lifetime.
/// Guest-visible copies such as a provider-owned child vector or fixed-memory
/// return slot are allowed only while their owning lease graph is active. A
/// naturally completed negative descendant remains an observable, terminated
/// tombstone and its slot cannot be reused until the outermost active lease
/// owning that graph is closed. Its future is nevertheless dropped
/// immediately. Guest execution cannot resume after the root lease is closed.
/// Before returning `Ready`, termination must withdraw every registration;
/// cancellation termination must make finite, panic-free progress without
/// polling the scheduler. If one future destructor unwinds, termination and
/// every remaining destructor must stay panic-free during that unwind; a
/// second panic is outside this contract. A successful finish must precede
/// guest-memory destruction, and every copied ID becomes invalid at that
/// point.
#[inline]
pub unsafe fn lease_child(
    id: WorkId,
) -> ::core::result::Result<ChildLease, ChildLeaseError> {
    match LOCAL_RUNTIME.try_with(|context| {
        let parent = context.current_work_id();
        let parent_context = context.with_bar(|bar| bar.context);
        context
            .with_work_tree_mut(|tree| tree.lease_child(parent, id))
            .map(|work| ChildLease {
                context: parent_context,
                origin: context,
                work,
            })
    }) {
        Some(Ok(lease)) => Ok(lease),
        Some(Err(error)) => Err(error.into()),
        None => Err(ChildLeaseError::RuntimeNotRunning),
    }
}

#[inline]
pub fn spawn_local<F>(future: F) -> WorkId
where
    F: Future<Output = ()> + 'static,
{
    LOCAL_RUNTIME
        .with(|context| context.spawn_local_inner(future))
        .expect("too many works")
}

#[inline]
pub fn spawn_local_module<M>(module: M) -> Result<WorkId>
where
    M: WorkModule + 'static,
{
    LOCAL_RUNTIME.with(|context| context.spawn_local_module_inner(module))
}

#[inline]
pub fn spawn_local_work<F>(future: F) -> WorkId
where
    F: WorkHandle + 'static,
{
    LOCAL_RUNTIME
        .with(|context| context.spawn_local_work_inner(future))
        .expect("too many works")
}

pub(super) fn capture_wake_token() -> WakeTokenRef {
    LOCAL_RUNTIME.with(|context| {
        let id = context.current_work_id();
        context
            .with_work_tree_mut(|tree| tree.wake_token(id))
            .expect("runtime wake-token identity exhausted")
    })
}

pub(super) fn wake_token(token: &WakeTokenRef) -> bool {
    let Some(context) = LOCAL_RUNTIME.try_with(::core::convert::identity)
    else {
        return false;
    };
    if !context.with_work_tree(|tree| {
        tree.is_runtime_generation(token.runtime_generation())
    }) {
        return false;
    }
    context.dispatch_wake(token);
    true
}

mod abi {
    use super::{LOCAL_RUNTIME, RuntimeContext, WorkId};

    #[unsafe(export_name = "wasm-direct::runtime::abort")]
    extern "C" fn __abort(target: WorkId) {
        LOCAL_RUNTIME.with(|context| {
            #[cfg(feature = "tracing-debug")]
            ::tracing::debug!("abort: {target}");

            let source = context.current_work_id();
            if source == target {
                return __abort_current();
            }
            let enqueue = context.with_work_tree(|tree| {
                if !tree.is_child(source, target) {
                    return None;
                }
                let Some(work) = (unsafe { tree.get(target) }) else {
                    return None;
                };
                if !work.is_spawned() {
                    return None;
                }
                let enqueue = !work.is_queued();
                work.abort();
                enqueue.then(|| tree.internal_id(target)).flatten()
            });
            if let Some(target) = enqueue {
                // SAFETY: `abort` transitioned this work to queued.
                unsafe { context.queue_enqueue(target) }
            }
        })
    }

    #[unsafe(export_name = "wasm-direct::runtime::current::abort")]
    extern "C" fn __abort_current() {
        LOCAL_RUNTIME.with(|context| {
            context.with_bar_mut(|bar| {
                #[cfg(feature = "tracing-debug")]
                ::tracing::debug!("abort-current: {}", bar.context.work_id());

                if bar.context.is_spawned() {
                    bar.state.abort()
                }
            })
        })
    }

    #[unsafe(export_name = "wasm-direct::runtime::current::id")]
    extern "C" fn __id() -> WorkId {
        LOCAL_RUNTIME.with(RuntimeContext::current_work_id)
    }

    #[unsafe(export_name = "wasm-direct::runtime::is-terminated")]
    extern "C" fn __is_terminated(target: WorkId) -> bool {
        LOCAL_RUNTIME.with(|context| {
            let source = context.current_work_id();
            if source == target {
                return false;
            }
            context.with_work_tree(|tree| {
                if !tree.is_child(source, target) {
                    return true;
                }
                tree.is_terminated(target)
            })
        })
    }

    #[unsafe(export_name = "wasm-direct::runtime::wake")]
    extern "C" fn __wake(target: WorkId) {
        LOCAL_RUNTIME.with(|context| {
            #[cfg(feature = "tracing-debug")]
            ::tracing::debug!("wake: {target}");

            let source = context.current_work_id();
            if source == target {
                return __wake_current();
            }
            let enqueue = context.with_work_tree(|tree| {
                let Some(work) = (unsafe { tree.get(target) }) else {
                    return None;
                };
                if !work.is_spawned() || work.is_queued() {
                    return None;
                }
                work.wake();
                tree.internal_id(target)
            });
            if let Some(target) = enqueue {
                // SAFETY: `wake` transitioned this work to queued.
                unsafe { context.queue_enqueue(target) }
            }
        })
    }

    #[unsafe(export_name = "wasm-direct::runtime::current::wake")]
    extern "C" fn __wake_current() {
        LOCAL_RUNTIME.with(|context| {
            context.with_bar_mut(|bar| {
                #[cfg(feature = "tracing-debug")]
                ::tracing::debug!("wake-current: {}", bar.context.work_id());
                bar.state.wake()
            })
        })
    }

    #[unsafe(export_name = "wasm-direct::runtime::current::will-abort")]
    extern "C" fn __will_abort() -> bool {
        LOCAL_RUNTIME
            .with(|context| context.with_bar(|bar| bar.state.will_abort()))
    }

    #[unsafe(export_name = "wasm-direct::runtime::current::will-wake")]
    extern "C" fn __will_wake() -> bool {
        LOCAL_RUNTIME
            .with(|context| context.with_bar(|bar| bar.state.will_wake()))
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use alloc::{collections::VecDeque, rc::Rc, vec, vec::Vec};
    use core::{
        cell::{Cell, RefCell},
        pin::Pin,
        task::{Context, Poll},
    };
    use std::{
        panic::{AssertUnwindSafe, catch_unwind},
        thread,
    };

    use crate::{
        default::TryDefault,
        primitive::{Primitive, ShortPrimitive},
    };

    use super::*;

    macro_rules! assert_not_impl {
        ($ty:ty: $bound:path) => {
            const _: fn() = || {
                struct Invalid;
                trait AmbiguousIfImpl<A> {
                    fn probe() {}
                }
                impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
                impl<T: ?Sized + $bound> AmbiguousIfImpl<Invalid> for T {}
                let _ = <$ty as AmbiguousIfImpl<_>>::probe;
            };
        };
    }

    assert_not_impl!(LocalRuntimeGuard<'static>: Send);
    assert_not_impl!(LocalRuntimeGuard<'static>: Sync);
    assert_not_impl!(ChildLease: Clone);
    assert_not_impl!(ChildLease: Send);
    assert_not_impl!(ChildLease: Sync);

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Event(&'static str, &'static str);

    struct Probe {
        events: Rc<RefCell<Vec<Event>>>,
        memory_alive: Rc<Cell<bool>>,
        name: &'static str,
        panic_on_drop: bool,
        panic_on_terminate: Option<usize>,
        pending_terminations: usize,
        ready_on_poll: bool,
        reenter: bool,
        spawn_on_drop: bool,
        terminate_count: Rc<Cell<usize>>,
    }

    impl Probe {
        fn new(
            name: &'static str,
            events: Rc<RefCell<Vec<Event>>>,
            memory_alive: Rc<Cell<bool>>,
        ) -> Self {
            Self {
                events,
                memory_alive,
                name,
                panic_on_drop: false,
                panic_on_terminate: None,
                pending_terminations: 0,
                ready_on_poll: false,
                reenter: false,
                spawn_on_drop: false,
                terminate_count: Rc::new(Cell::new(0)),
            }
        }

        fn pending(mut self, count: usize) -> Self {
            self.pending_terminations = count;
            self
        }

        fn panic_on_terminate(mut self, count: usize) -> Self {
            self.panic_on_terminate = Some(count);
            self
        }

        fn panic_on_drop(mut self) -> Self {
            self.panic_on_drop = true;
            self
        }

        fn ready_on_poll(mut self) -> Self {
            self.ready_on_poll = true;
            self
        }

        fn reenter(mut self) -> Self {
            self.reenter = true;
            self
        }

        fn spawn_on_drop(mut self) -> Self {
            self.spawn_on_drop = true;
            self
        }

        fn terminate_count(&self) -> Rc<Cell<usize>> {
            Rc::clone(&self.terminate_count)
        }

        fn reenter_runtime(&self) {
            assert!(is_running());
            let id = WorkId::current();
            id.wake();
            id.abort();
            assert!(matches!(
                unsafe { lease_child(WorkId::NIL) },
                Err(ChildLeaseError::Nil)
            ));
        }
    }

    impl Future for Probe {
        type Output = ();

        fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
            if self.ready_on_poll {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }
    }

    impl WorkHandle for Probe {
        fn terminate(&mut self) -> Poll<()> {
            let count = self.terminate_count.get() + 1;
            self.terminate_count.set(count);
            self.events.borrow_mut().push(Event("terminate", self.name));
            if self.reenter {
                self.reenter_runtime()
            }
            if self.panic_on_terminate == Some(count) {
                panic!("termination canary")
            }
            if count <= self.pending_terminations {
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        }
    }

    impl Drop for Probe {
        fn drop(&mut self) {
            assert!(self.memory_alive.get());
            self.events.borrow_mut().push(Event("drop", self.name));
            if self.reenter {
                self.reenter_runtime()
            }
            if self.spawn_on_drop {
                let child = Probe::new(
                    "rejected",
                    Rc::clone(&self.events),
                    Rc::clone(&self.memory_alive),
                );
                assert!(
                    LOCAL_RUNTIME
                        .with(|context| context.spawn_local_work_inner(child))
                        .is_none()
                );
            }
            if self.panic_on_drop {
                panic!("drop canary")
            }
        }
    }

    fn runtime() -> LocalRuntime {
        TryDefault::try_default().unwrap()
    }

    fn spawn_under<F>(
        context: RuntimeContext,
        parent: WorkId,
        future: F,
    ) -> WorkId
    where
        F: WorkHandle + 'static,
    {
        let inserted = context
            .with_work_tree_mut(|tree| {
                tree.insert(parent, Work::new_builder(future).spawn())
            })
            .unwrap();
        unsafe { context.queue_enqueue(inserted.slot) };
        inserted.id
    }

    fn work_context(context: RuntimeContext, id: WorkId) -> ContextRegisterBar {
        context.with_work_tree(|tree| {
            unsafe { tree.get(id).unwrap_unchecked() }.context()
        })
    }

    fn mark_terminated(context: RuntimeContext, id: WorkId) {
        context.with_work_tree(|tree| {
            unsafe { tree.get(id).unwrap_unchecked() }.abort()
        })
    }

    fn dequeue_and_reset(context: RuntimeContext, id: WorkId) {
        let slot = context.with_work_tree(|tree| tree.internal_id(id)).unwrap();
        assert_eq!(context.queue_dequeue(), Some(slot));
        context.with_work_tree(|tree| {
            unsafe { tree.get(id).unwrap_unchecked() }.reset()
        })
    }

    #[test]
    fn cancelled_lease_drops_descendants_before_memory() {
        let runtime = runtime();
        let context = runtime.context();
        let guard = runtime.enter();
        let events = Rc::new(RefCell::new(Vec::new()));
        let memory_alive = Rc::new(Cell::new(true));
        let target = spawn_under(
            context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            Probe::new("target", Rc::clone(&events), Rc::clone(&memory_alive)),
        );
        let mut lease = unsafe { lease_child(target) }.unwrap();
        let target = lease.id().unwrap();
        let child = spawn_under(
            context,
            target,
            Probe::new("child", Rc::clone(&events), Rc::clone(&memory_alive)),
        );
        spawn_under(
            context,
            child,
            Probe::new("leaf", Rc::clone(&events), Rc::clone(&memory_alive)),
        );

        lease.finish(true).unwrap();
        assert_eq!(
            *events.borrow(),
            vec![
                Event("terminate", "leaf"),
                Event("drop", "leaf"),
                Event("terminate", "child"),
                Event("drop", "child"),
                Event("terminate", "target"),
                Event("drop", "target"),
            ]
        );
        assert_eq!(
            runtime.len(),
            LocalRuntime::<DefaultWorkQueue>::NUM_BUILTIN_WORKS
        );
        memory_alive.set(false);
        drop(lease);
        drop(guard);
    }

    #[test]
    fn unfinished_lease_drop_is_synchronous_raii_cancellation() {
        let runtime = runtime();
        let context = runtime.context();
        let guard = runtime.enter();
        let events = Rc::new(RefCell::new(Vec::new()));
        let memory_alive = Rc::new(Cell::new(true));
        let target = spawn_under(
            context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            Probe::new("target", Rc::clone(&events), Rc::clone(&memory_alive))
                .pending(1),
        );

        let lease = unsafe { lease_child(target) }.unwrap();
        drop(lease);
        assert_eq!(
            *events.borrow(),
            vec![
                Event("terminate", "target"),
                Event("terminate", "target"),
                Event("drop", "target"),
            ]
        );
        assert_eq!(
            runtime.len(),
            LocalRuntime::<DefaultWorkQueue>::NUM_BUILTIN_WORKS
        );
        memory_alive.set(false);
        drop(guard);
    }

    #[test]
    fn rejected_reentrant_spawn_drops_future_before_memory() {
        let runtime = runtime();
        let context = runtime.context();
        let guard = runtime.enter();
        let events = Rc::new(RefCell::new(Vec::new()));
        let memory_alive = Rc::new(Cell::new(true));
        let target = spawn_under(
            context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            Probe::new("target", Rc::clone(&events), Rc::clone(&memory_alive))
                .spawn_on_drop(),
        );
        let mut lease = unsafe { lease_child(target) }.unwrap();

        lease.finish(true).unwrap();
        assert_eq!(
            *events.borrow(),
            vec![
                Event("terminate", "target"),
                Event("drop", "target"),
                Event("drop", "rejected"),
            ]
        );
        assert_eq!(
            runtime.len(),
            LocalRuntime::<DefaultWorkQueue>::NUM_BUILTIN_WORKS
        );
        memory_alive.set(false);
        drop(lease);
        drop(guard);
    }

    #[test]
    fn lease_rejects_a_work_after_scheduler_handoff() {
        let runtime = runtime();
        let context = runtime.context();
        let guard = runtime.enter();
        let events = Rc::new(RefCell::new(Vec::new()));
        let memory_alive = Rc::new(Cell::new(true));
        let target = spawn_under(
            context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            Probe::new("target", Rc::clone(&events), Rc::clone(&memory_alive)),
        );
        let slot = context
            .with_work_tree(|tree| tree.internal_id(target))
            .unwrap();
        let _work = context
            .with_work_tree_mut(|tree| tree.begin_call(slot))
            .unwrap();
        context.with_work_tree_mut(|tree| tree.cancel_call(slot));

        assert!(matches!(
            unsafe { lease_child(target) },
            Err(ChildLeaseError::Ineligible)
        ));
        drop(guard);
        drop(runtime);
        memory_alive.set(false);
    }

    #[test]
    fn lease_requires_no_children_or_published_waker() {
        let runtime = runtime();
        let context = runtime.context();
        let guard = runtime.enter();
        let events = Rc::new(RefCell::new(Vec::new()));
        let memory_alive = Rc::new(Cell::new(true));
        let parent = spawn_under(
            context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            Probe::new("parent", Rc::clone(&events), Rc::clone(&memory_alive)),
        );
        spawn_under(
            context,
            parent,
            Probe::new("child", Rc::clone(&events), Rc::clone(&memory_alive)),
        );
        assert!(matches!(
            unsafe { lease_child(parent) },
            Err(ChildLeaseError::Ineligible)
        ));

        let target = spawn_under(
            context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            Probe::new("target", Rc::clone(&events), Rc::clone(&memory_alive)),
        );
        let target_guard =
            context.register_guard(work_context(context, target));
        let waker = super::super::current_waker().clone();
        drop(target_guard);
        assert!(matches!(
            unsafe { lease_child(target) },
            Err(ChildLeaseError::Ineligible)
        ));

        drop(waker);
        drop(guard);
        drop(runtime);
        memory_alive.set(false);
    }

    #[test]
    fn natural_finish_pending_is_retryable_and_preserves_unrelated_fifo() {
        let runtime = runtime();
        let context = runtime.context();
        let guard = runtime.enter();
        let events = Rc::new(RefCell::new(Vec::new()));
        let memory_alive = Rc::new(Cell::new(true));
        let probe =
            Probe::new("target", Rc::clone(&events), Rc::clone(&memory_alive))
                .pending(1);
        let terminate_count = probe.terminate_count();
        let target = spawn_under(
            context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            probe,
        );
        let unrelated = spawn_under(
            context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            Probe::new(
                "unrelated",
                Rc::clone(&events),
                Rc::clone(&memory_alive),
            ),
        );
        let mut lease = unsafe { lease_child(target) }.unwrap();
        let target = lease.id().unwrap();
        mark_terminated(context, target);

        assert_eq!(
            lease.finish(false),
            Err(ChildLeaseError::TerminationPending)
        );
        assert_eq!(lease.id(), Err(ChildLeaseError::StaleGeneration));
        assert!(!super::super::abi::is_terminated(target.into_inner()));
        assert_eq!(terminate_count.get(), 1);
        assert_eq!(lease.finish(false), Ok(()));
        assert!(super::super::abi::is_terminated(target.into_inner()));
        assert_eq!(terminate_count.get(), 2);
        assert_eq!(context.queue_dequeue(), Some(unrelated));
        assert_eq!(context.queue_dequeue(), None);
        assert_eq!(
            *events.borrow(),
            vec![
                Event("terminate", "target"),
                Event("terminate", "target"),
                Event("drop", "target"),
            ]
        );
        drop(lease);
        drop(guard);
        drop(runtime);
        memory_alive.set(false);
    }

    #[test]
    fn termination_pending_retains_completed_descendant_slot() {
        let runtime = runtime();
        let context = runtime.context();
        let guard = runtime.enter();
        let events = Rc::new(RefCell::new(Vec::new()));
        let memory_alive = Rc::new(Cell::new(true));
        let target = spawn_under(
            context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            Probe::new("target", Rc::clone(&events), Rc::clone(&memory_alive))
                .pending(1),
        );
        let mut lease = unsafe { lease_child(target) }.unwrap();
        let target = lease.id().unwrap();
        let child = spawn_under(
            context,
            target,
            Probe::new("child", Rc::clone(&events), Rc::clone(&memory_alive))
                .ready_on_poll(),
        );
        let child_slot = context
            .with_work_tree(|tree| tree.internal_id(child))
            .unwrap();
        drop(guard);

        runtime.poll();
        let guard = runtime.enter();
        mark_terminated(context, target);
        assert_eq!(
            lease.finish(false),
            Err(ChildLeaseError::TerminationPending)
        );
        assert_eq!(
            context.with_work_tree(|tree| tree.internal_id(child)),
            Some(child_slot),
        );
        assert!(super::super::abi::is_terminated(child.into_inner()));
        let unrelated = spawn_under(
            context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            Probe::new(
                "unrelated",
                Rc::clone(&events),
                Rc::clone(&memory_alive),
            ),
        );
        assert_ne!(
            context
                .with_work_tree(|tree| tree.internal_id(unrelated))
                .unwrap(),
            child_slot,
        );

        assert_eq!(lease.finish(false), Ok(()));
        assert_eq!(
            context.with_work_tree(|tree| tree.internal_id(child)),
            None
        );
        assert_eq!(context.queue_dequeue(), Some(unrelated));
        assert_eq!(context.queue_dequeue(), None);
        assert_eq!(
            *events.borrow(),
            vec![
                Event("terminate", "child"),
                Event("drop", "child"),
                Event("terminate", "target"),
                Event("terminate", "target"),
                Event("drop", "target"),
            ]
        );
        drop(lease);
        drop(guard);
        drop(runtime);
        memory_alive.set(false);
    }

    #[test]
    fn mismatch_errors_do_not_touch_either_runtime() {
        let origin = runtime();
        let context = origin.context();
        let guard = origin.enter();
        let events = Rc::new(RefCell::new(Vec::new()));
        let memory_alive = Rc::new(Cell::new(true));
        let target = spawn_under(
            context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            Probe::new("target", Rc::clone(&events), Rc::clone(&memory_alive)),
        );
        let sibling = spawn_under(
            context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            Probe::new("sibling", Rc::clone(&events), Rc::clone(&memory_alive)),
        );
        let mut lease = unsafe { lease_child(target) }.unwrap();
        let target = lease.id().unwrap();
        assert!(matches!(
            unsafe { lease_child(target) },
            Err(ChildLeaseError::AlreadyLeased)
        ));

        lease.work.generation += 1;
        assert_eq!(lease.finish(true), Err(ChildLeaseError::StaleGeneration));
        lease.work.generation -= 1;
        let sibling_context = work_context(context, sibling);
        let sibling_guard = context.register_guard(sibling_context);
        assert_eq!(lease.finish(true), Err(ChildLeaseError::ParentMismatch));
        drop(sibling_guard);
        assert!(
            context
                .with_work_tree(|tree| unsafe { tree.get(target) }.is_some())
        );
        assert!(events.borrow().is_empty());
        drop(guard);

        let other = runtime();
        let other_guard = other.enter();
        assert_eq!(lease.finish(true), Err(ChildLeaseError::RuntimeMismatch));
        assert_eq!(
            other.len(),
            LocalRuntime::<DefaultWorkQueue>::NUM_BUILTIN_WORKS
        );
        drop(other_guard);
        drop(other);

        let guard = origin.enter();
        lease.finish(true).unwrap();
        assert_eq!(
            *events.borrow(),
            vec![Event("terminate", "target"), Event("drop", "target")]
        );
        drop(lease);
        drop(guard);
        drop(origin);
        memory_alive.set(false);
    }

    #[test]
    fn ancestor_cancellation_composes_nested_pending_lease() {
        let runtime = runtime();
        let context = runtime.context();
        let guard = runtime.enter();
        let events = Rc::new(RefCell::new(Vec::new()));
        let memory_alive = Rc::new(Cell::new(true));
        let target = spawn_under(
            context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            Probe::new("target", Rc::clone(&events), Rc::clone(&memory_alive)),
        );
        let mut target_lease = unsafe { lease_child(target) }.unwrap();
        let target = target_lease.id().unwrap();
        assert!(target.into_inner() < 0);
        let child_probe =
            Probe::new("child", Rc::clone(&events), Rc::clone(&memory_alive))
                .pending(1);
        let child = spawn_under(context, target, child_probe);

        let target_guard =
            context.register_guard(work_context(context, target));
        let mut child_lease = unsafe { lease_child(child) }.unwrap();
        let child = child_lease.id().unwrap();
        assert!(child.into_inner() < 0);
        mark_terminated(context, child);
        assert_eq!(
            child_lease.finish(false),
            Err(ChildLeaseError::TerminationPending)
        );
        drop(target_guard);

        target_lease.finish(true).unwrap();
        assert_eq!(child_lease.finish(false), Ok(()));
        assert_eq!(
            *events.borrow(),
            vec![
                Event("terminate", "child"),
                Event("terminate", "child"),
                Event("drop", "child"),
                Event("terminate", "target"),
                Event("drop", "target"),
            ]
        );
        drop(child_lease);
        drop(target_lease);
        memory_alive.set(false);
        drop(guard);
    }

    #[test]
    fn terminate_panic_finalizes_tombstones_and_allows_reentry() {
        let runtime = runtime();
        let context = runtime.context();
        let guard = runtime.enter();
        let events = Rc::new(RefCell::new(Vec::new()));
        let memory_alive = Rc::new(Cell::new(true));
        let probe =
            Probe::new("target", Rc::clone(&events), Rc::clone(&memory_alive))
                .reenter()
                .panic_on_terminate(1);
        let terminate_count = probe.terminate_count();
        let target = spawn_under(
            context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            probe,
        );
        let mut lease = unsafe { lease_child(target) }.unwrap();

        let panic = catch_unwind(AssertUnwindSafe(|| lease.finish(true)));
        assert!(panic.is_err());
        assert!(lease.work.is_finished());
        assert_eq!(lease.finish(true), Ok(()));
        assert_eq!(
            runtime.len(),
            LocalRuntime::<DefaultWorkQueue>::NUM_BUILTIN_WORKS
        );
        assert_eq!(
            *events.borrow(),
            vec![
                Event("terminate", "target"),
                Event("terminate", "target"),
                Event("drop", "target"),
            ]
        );
        assert_eq!(terminate_count.get(), 2);
        drop(lease);
        memory_alive.set(false);
        drop(guard);
    }

    #[test]
    fn multi_node_single_drop_panic_finishes_leases_and_restores_tls() {
        let runtime = runtime();
        let context = runtime.context();
        let guard = runtime.enter();
        let events = Rc::new(RefCell::new(Vec::new()));
        let memory_alive = Rc::new(Cell::new(true));
        let target = spawn_under(
            context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            Probe::new("target", Rc::clone(&events), Rc::clone(&memory_alive)),
        );
        let mut target_lease = unsafe { lease_child(target) }.unwrap();
        let target = target_lease.id().unwrap();
        let child = spawn_under(
            context,
            target,
            Probe::new("child", Rc::clone(&events), Rc::clone(&memory_alive)),
        );
        let target_guard =
            context.register_guard(work_context(context, target));
        let mut child_lease = unsafe { lease_child(child) }.unwrap();
        let child = child_lease.id().unwrap();
        spawn_under(
            context,
            child,
            Probe::new("leaf", Rc::clone(&events), Rc::clone(&memory_alive))
                .panic_on_drop(),
        );
        drop(target_guard);

        let panic =
            catch_unwind(AssertUnwindSafe(|| target_lease.finish(true)));
        assert!(panic.is_err());
        assert!(target_lease.work.is_finished());
        assert!(child_lease.work.is_finished());
        assert_eq!(target_lease.finish(true), Ok(()));
        assert_eq!(child_lease.finish(false), Ok(()));
        assert_eq!(
            runtime.len(),
            LocalRuntime::<DefaultWorkQueue>::NUM_BUILTIN_WORKS
        );
        assert!(LOCAL_RUNTIME.with(|current| current.is_same_runtime(context)));
        assert_eq!(
            context.current_work_id(),
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT
        );
        assert_eq!(
            *events.borrow(),
            vec![
                Event("terminate", "leaf"),
                Event("drop", "leaf"),
                Event("terminate", "child"),
                Event("drop", "child"),
                Event("terminate", "target"),
                Event("drop", "target"),
            ]
        );
        drop(child_lease);
        drop(target_lease);
        memory_alive.set(false);
        drop(guard);
    }

    #[test]
    fn wake_inbox_delivers_and_rejects_late_aba() {
        let origin = runtime();
        let context = origin.context();
        let guard = origin.enter();
        let events = Rc::new(RefCell::new(Vec::new()));
        let memory_alive = Rc::new(Cell::new(true));
        let historical = spawn_under(
            context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            Probe::new(
                "historical",
                Rc::clone(&events),
                Rc::clone(&memory_alive),
            ),
        );
        let historical_guard =
            context.register_guard(work_context(context, historical));
        let historical_waker = super::super::current_waker().clone();
        drop(historical_guard);
        dequeue_and_reset(context, historical);
        let historical_closing = context
            .with_work_tree_mut(|tree| tree.prepare_cancel(historical))
            .unwrap();
        context.cancel_prepared(historical_closing);

        let target = spawn_under(
            context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            Probe::new("target", Rc::clone(&events), Rc::clone(&memory_alive)),
        );
        assert_eq!(target, historical);
        let mut lease = unsafe { lease_child(target) }.unwrap();
        let target = lease.id().unwrap();
        let target_guard =
            context.register_guard(work_context(context, target));
        let waker = super::super::current_waker().clone();
        assert!(waker.will_wake(&waker.clone()));
        drop(target_guard);
        dequeue_and_reset(context, target);
        historical.wake();
        historical.abort();
        assert_eq!(context.queue_dequeue(), None);
        assert!(!super::super::abi::is_terminated(target.into_inner()));
        historical_waker.wake_by_ref();
        context.drain_wake_inbox();
        assert_eq!(context.queue_dequeue(), None);
        assert!(!context.with_work_tree(|tree| {
            unsafe { tree.get(target).unwrap_unchecked() }.is_queued()
        }));
        drop(historical_waker);
        drop(guard);

        let thread_waker = waker.clone();
        thread::spawn(move || thread_waker.wake()).join().unwrap();
        let guard = origin.enter();
        context.drain_wake_inbox();
        dequeue_and_reset(context, target);
        drop(guard);

        let other = runtime();
        let other_context = other.context();
        let other_guard = other.enter();
        let other_target = spawn_under(
            other_context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            Probe::new("other", Rc::clone(&events), Rc::clone(&memory_alive)),
        );
        let mut other_lease = unsafe { lease_child(other_target) }.unwrap();
        let other_target = other_lease.id().unwrap();
        dequeue_and_reset(other_context, other_target);
        waker.wake_by_ref();
        assert_eq!(other_context.queue_dequeue(), None);
        other_lease.finish(true).unwrap();
        drop(other_lease);
        drop(other_guard);
        drop(other);

        let guard = origin.enter();
        context.drain_wake_inbox();
        dequeue_and_reset(context, target);
        drop(guard);
        waker.wake_by_ref();
        let guard = origin.enter();
        context.drain_wake_inbox();
        dequeue_and_reset(context, target);

        lease.finish(true).unwrap();
        let replacement = spawn_under(
            context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            Probe::new(
                "replacement",
                Rc::clone(&events),
                Rc::clone(&memory_alive),
            ),
        );
        assert_eq!(replacement, historical);
        dequeue_and_reset(context, replacement);
        drop(guard);
        waker.wake_by_ref();
        let guard = origin.enter();
        context.drain_wake_inbox();
        assert_eq!(context.queue_dequeue(), None);
        assert!(!context.with_work_tree(|tree| {
            unsafe { tree.get(replacement).unwrap_unchecked() }.is_queued()
        }));

        drop(lease);
        drop(waker);
        drop(guard);
        drop(origin);
        memory_alive.set(false);
    }

    #[test]
    fn natural_scheduler_completion_drops_future_and_retains_tombstone() {
        let runtime = runtime();
        let context = runtime.context();
        let guard = runtime.enter();
        let events = Rc::new(RefCell::new(Vec::new()));
        let memory_alive = Rc::new(Cell::new(true));
        let target = spawn_under(
            context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            Probe::new("target", Rc::clone(&events), Rc::clone(&memory_alive))
                .ready_on_poll(),
        );
        let mut lease = unsafe { lease_child(target) }.unwrap();
        let target = lease.id().unwrap();
        drop(guard);

        runtime.poll();
        let guard = runtime.enter();
        assert!(!lease.work.is_finished());
        assert_eq!(lease.id(), Err(ChildLeaseError::StaleGeneration));
        assert!(super::super::abi::is_terminated(target.into_inner()));
        assert_eq!(
            runtime.len(),
            LocalRuntime::<DefaultWorkQueue>::NUM_BUILTIN_WORKS
                + RawWorkId::ONE,
        );
        assert_eq!(
            *events.borrow(),
            vec![Event("terminate", "target"), Event("drop", "target")]
        );
        assert_eq!(lease.finish(false), Ok(()));
        assert!(lease.work.is_finished());
        assert_eq!(
            runtime.len(),
            LocalRuntime::<DefaultWorkQueue>::NUM_BUILTIN_WORKS
        );
        assert_eq!(
            *events.borrow(),
            vec![Event("terminate", "target"), Event("drop", "target")]
        );
        drop(lease);
        memory_alive.set(false);
        drop(guard);
    }

    #[test]
    fn natural_drop_unwind_still_retains_finishable_tombstone() {
        let runtime = runtime();
        let context = runtime.context();
        let guard = runtime.enter();
        let events = Rc::new(RefCell::new(Vec::new()));
        let memory_alive = Rc::new(Cell::new(true));
        let target = spawn_under(
            context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            Probe::new("target", Rc::clone(&events), Rc::clone(&memory_alive))
                .ready_on_poll()
                .panic_on_drop(),
        );
        let mut lease = unsafe { lease_child(target) }.unwrap();
        let target = lease.id().unwrap();
        drop(guard);

        let panic = catch_unwind(AssertUnwindSafe(|| runtime.poll()));
        assert!(panic.is_err());
        let guard = runtime.enter();
        assert!(super::super::abi::is_terminated(target.into_inner()));
        assert!(!lease.work.is_finished());
        assert_eq!(lease.finish(false), Ok(()));
        assert!(lease.work.is_finished());
        assert_eq!(
            *events.borrow(),
            vec![Event("terminate", "target"), Event("drop", "target")]
        );
        drop(lease);
        memory_alive.set(false);
        drop(guard);
    }

    #[test]
    fn completed_negative_slot_is_quarantined_until_root_finish() {
        let runtime = runtime();
        let context = runtime.context();
        let guard = runtime.enter();
        let events = Rc::new(RefCell::new(Vec::new()));
        let memory_alive = Rc::new(Cell::new(true));
        let target = spawn_under(
            context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            Probe::new("target", Rc::clone(&events), Rc::clone(&memory_alive)),
        );
        let mut lease = unsafe { lease_child(target) }.unwrap();
        let target = lease.id().unwrap();
        let child = spawn_under(
            context,
            target,
            Probe::new("child", Rc::clone(&events), Rc::clone(&memory_alive))
                .ready_on_poll(),
        );
        let child_slot = context
            .with_work_tree(|tree| tree.internal_id(child))
            .unwrap();
        let child_guard = context.register_guard(work_context(context, child));
        let child_waker = super::super::current_waker().clone();
        drop(child_guard);
        drop(guard);

        runtime.poll();
        let guard = runtime.enter();
        assert!(super::super::abi::is_terminated(child.into_inner()));
        assert_eq!(
            context.with_work_tree(|tree| tree.internal_id(child)),
            Some(child_slot),
        );
        dequeue_and_reset(context, target);
        child.wake();
        child.abort();
        child_waker.wake_by_ref();
        context.drain_wake_inbox();
        assert_eq!(context.queue_dequeue(), None);
        assert!(super::super::abi::is_terminated(child.into_inner()));
        let target_guard =
            context.register_guard(work_context(context, target));
        let replacement = spawn_under(
            context,
            target,
            Probe::new(
                "replacement",
                Rc::clone(&events),
                Rc::clone(&memory_alive),
            ),
        );
        assert!(replacement.into_inner() < 0);
        assert_ne!(
            context
                .with_work_tree(|tree| tree.internal_id(replacement))
                .unwrap(),
            child_slot,
        );
        drop(target_guard);
        lease.finish(true).unwrap();
        assert_eq!(
            context.with_work_tree(|tree| tree.internal_id(child)),
            None,
        );

        let first = spawn_under(
            context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            Probe::new("first", Rc::clone(&events), Rc::clone(&memory_alive)),
        );
        let second = spawn_under(
            context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            Probe::new("second", Rc::clone(&events), Rc::clone(&memory_alive)),
        );
        let third = spawn_under(
            context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            Probe::new("third", Rc::clone(&events), Rc::clone(&memory_alive)),
        );
        let first_slot = context
            .with_work_tree(|tree| tree.internal_id(first))
            .unwrap();
        let second_slot = context
            .with_work_tree(|tree| tree.internal_id(second))
            .unwrap();
        let third_slot = context
            .with_work_tree(|tree| tree.internal_id(third))
            .unwrap();
        let reused = if first_slot == child_slot {
            first
        } else if second_slot == child_slot {
            second
        } else {
            assert_eq!(third_slot, child_slot);
            third
        };
        dequeue_and_reset(context, first);
        dequeue_and_reset(context, second);
        dequeue_and_reset(context, third);
        child.wake();
        child.abort();
        child_waker.wake_by_ref();
        context.drain_wake_inbox();
        assert_eq!(context.queue_dequeue(), None);
        assert!(!context.with_work_tree(|tree| {
            unsafe { tree.get(reused).unwrap_unchecked() }.is_queued()
        }));
        drop(lease);
        drop(child_waker);
        drop(guard);
        drop(runtime);
        memory_alive.set(false);
    }

    #[test]
    fn nested_natural_completion_is_released_by_ancestor_finish() {
        let runtime = runtime();
        let context = runtime.context();
        let guard = runtime.enter();
        let events = Rc::new(RefCell::new(Vec::new()));
        let memory_alive = Rc::new(Cell::new(true));
        let target = spawn_under(
            context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            Probe::new("target", Rc::clone(&events), Rc::clone(&memory_alive)),
        );
        let mut target_lease = unsafe { lease_child(target) }.unwrap();
        let target = target_lease.id().unwrap();
        let child = spawn_under(
            context,
            target,
            Probe::new("child", Rc::clone(&events), Rc::clone(&memory_alive))
                .ready_on_poll(),
        );
        let target_guard =
            context.register_guard(work_context(context, target));
        let mut child_lease = unsafe { lease_child(child) }.unwrap();
        let child = child_lease.id().unwrap();
        drop(target_guard);
        drop(guard);

        runtime.poll();
        let guard = runtime.enter();
        assert!(super::super::abi::is_terminated(child.into_inner()));
        assert!(!child_lease.work.is_finished());
        assert_eq!(child_lease.id(), Err(ChildLeaseError::StaleGeneration));
        assert_eq!(
            *events.borrow(),
            vec![Event("terminate", "child"), Event("drop", "child")]
        );

        let target_guard =
            context.register_guard(work_context(context, target));
        assert_eq!(child_lease.finish(false), Ok(()));
        drop(target_guard);
        assert!(child_lease.work.is_finished());
        assert!(
            context
                .with_work_tree(|tree| tree.internal_id(child))
                .is_some()
        );
        target_lease.finish(true).unwrap();
        assert!(child_lease.work.is_finished());
        assert_eq!(
            context.with_work_tree(|tree| tree.internal_id(child)),
            None
        );
        assert_eq!(child_lease.finish(false), Ok(()));
        assert_eq!(
            *events.borrow(),
            vec![
                Event("terminate", "child"),
                Event("drop", "child"),
                Event("terminate", "target"),
                Event("drop", "target"),
            ]
        );
        drop(child_lease);
        drop(target_lease);
        memory_alive.set(false);
        drop(guard);
    }

    #[test]
    fn ordinary_natural_completion_still_reuses_the_slot_immediately() {
        let runtime = runtime();
        let context = runtime.context();
        let guard = runtime.enter();
        let events = Rc::new(RefCell::new(Vec::new()));
        let memory_alive = Rc::new(Cell::new(true));
        let target = spawn_under(
            context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            Probe::new("target", Rc::clone(&events), Rc::clone(&memory_alive))
                .ready_on_poll(),
        );
        let slot = context
            .with_work_tree(|tree| tree.internal_id(target))
            .unwrap();
        drop(guard);

        runtime.poll();
        let guard = runtime.enter();
        assert_eq!(
            context.with_work_tree(|tree| tree.internal_id(target)),
            None
        );
        assert_eq!(
            *events.borrow(),
            vec![Event("terminate", "target"), Event("drop", "target")]
        );
        let replacement = spawn_under(
            context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            Probe::new(
                "replacement",
                Rc::clone(&events),
                Rc::clone(&memory_alive),
            ),
        );
        assert_eq!(
            context
                .with_work_tree(|tree| tree.internal_id(replacement))
                .unwrap(),
            slot,
        );
        drop(guard);
        drop(runtime);
        memory_alive.set(false);
    }

    #[test]
    fn shutdown_is_postorder_and_finishes_live_tokens() {
        let runtime = runtime();
        let context = runtime.context();
        let guard = runtime.enter();
        let events = Rc::new(RefCell::new(Vec::new()));
        let memory_alive = Rc::new(Cell::new(true));
        let target = spawn_under(
            context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            Probe::new("target", Rc::clone(&events), Rc::clone(&memory_alive)),
        );
        let lease = unsafe { lease_child(target) }.unwrap();
        let target = lease.id().unwrap();
        let child = spawn_under(
            context,
            target,
            Probe::new("child", Rc::clone(&events), Rc::clone(&memory_alive))
                .ready_on_poll(),
        );

        drop(guard);
        runtime.poll();
        let guard = runtime.enter();
        assert!(super::super::abi::is_terminated(child.into_inner()));
        assert_eq!(
            *events.borrow(),
            vec![Event("terminate", "child"), Event("drop", "child")]
        );

        context.shutdown();
        assert!(lease.work.is_finished());
        assert_eq!(
            *events.borrow(),
            vec![
                Event("terminate", "child"),
                Event("drop", "child"),
                Event("terminate", "target"),
                Event("drop", "target"),
            ]
        );
        drop(lease);
        memory_alive.set(false);
        drop(guard);
    }

    #[test]
    fn shutdown_drops_unleased_never_terminate_without_waiting() {
        let runtime = runtime();
        let context = runtime.context();
        let guard = runtime.enter();
        let events = Rc::new(RefCell::new(Vec::new()));
        let memory_alive = Rc::new(Cell::new(true));
        let probe = Probe::new(
            "ordinary",
            Rc::clone(&events),
            Rc::clone(&memory_alive),
        )
        .pending(usize::MAX);
        let terminate_count = probe.terminate_count();
        spawn_under(
            context,
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            probe,
        );
        drop(guard);

        drop(runtime);
        assert_eq!(terminate_count.get(), 0);
        assert_eq!(*events.borrow(), vec![Event("drop", "ordinary")]);
        memory_alive.set(false);
    }

    #[test]
    fn no_lease_shutdown_keeps_auxiliary_storage_unallocated() {
        let runtime = runtime();
        let context = runtime.context();
        assert_eq!(context.with_work_tree(WorkTree::auxiliary_capacity), 0);
        let guard = runtime.enter();

        context.shutdown();
        assert_eq!(context.with_work_tree(WorkTree::auxiliary_capacity), 0);

        drop(guard);
        drop(runtime);
    }

    #[test]
    fn shutdown_restores_another_active_runtime_on_success_and_unwind() {
        let first = runtime();
        let first_context = first.context();
        let first_guard = first.enter();

        let events = Rc::new(RefCell::new(Vec::new()));
        let memory_alive = Rc::new(Cell::new(true));
        let second = runtime();
        spawn_under(
            second.context(),
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            Probe::new("second", Rc::clone(&events), Rc::clone(&memory_alive))
                .reenter(),
        );
        drop(second);
        assert!(
            LOCAL_RUNTIME
                .with(|current| { current.is_same_runtime(first_context) })
        );
        assert_eq!(*events.borrow(), vec![Event("drop", "second")]);
        memory_alive.set(false);

        let events = Rc::new(RefCell::new(Vec::new()));
        let memory_alive = Rc::new(Cell::new(true));
        let third = runtime();
        spawn_under(
            third.context(),
            LocalRuntime::<DefaultWorkQueue>::WORK_ID_INIT,
            Probe::new("third", Rc::clone(&events), Rc::clone(&memory_alive))
                .reenter()
                .panic_on_drop(),
        );
        let panic = catch_unwind(AssertUnwindSafe(|| drop(third)));
        assert!(panic.is_err());
        assert!(
            LOCAL_RUNTIME
                .with(|current| { current.is_same_runtime(first_context) })
        );
        assert_eq!(*events.borrow(), vec![Event("drop", "third")]);
        memory_alive.set(false);

        drop(first_guard);
        drop(first);
    }

    #[derive(Debug, Default)]
    struct CustomQueue {
        queue: VecDeque<WorkId>,
        saw_negative: Rc<Cell<bool>>,
    }

    impl crate::work_queue::WorkQueue<WorkId, RawWorkId> for CustomQueue {
        fn capacity(&self) -> RawWorkId {
            RawWorkId::MAX
        }

        fn dequeue(self: Pin<&mut Self>) -> Option<WorkId> {
            self.get_mut().queue.pop_front()
        }

        unsafe fn enqueue_unchecked(self: Pin<&mut Self>, id: WorkId) {
            let this = unsafe { self.get_unchecked_mut() };
            if id.into_inner() < 0 {
                this.saw_negative.set(true)
            }
            this.queue.push_back(id)
        }

        fn len(&self) -> RawWorkId {
            unsafe { RawWorkId::from_usize_unchecked(self.queue.len()) }
        }
    }

    #[test]
    fn typed_runtime_context_supports_custom_and_dyn_queues() {
        let custom = LocalRuntime::new(CustomQueue::default()).unwrap();
        assert_eq!(
            custom.len(),
            LocalRuntime::<DefaultWorkQueue>::NUM_BUILTIN_WORKS
        );
        drop(custom);

        let dynamic = LocalRuntime::new_dyn(CustomQueue::default()).unwrap();
        assert_eq!(
            dynamic.len(),
            LocalRuntime::<DefaultWorkQueue>::NUM_BUILTIN_WORKS
        );
        drop(dynamic);
    }

    #[test]
    fn leased_graph_keeps_custom_queue_tokens_internal() {
        let saw_negative = Rc::new(Cell::new(false));
        let runtime = LocalRuntime::new(CustomQueue {
            queue: VecDeque::new(),
            saw_negative: Rc::clone(&saw_negative),
        })
        .unwrap();
        let context = runtime.context();
        unsafe { context.enter_to_init() };
        let guard = unsafe { runtime.enter_unchecked() };
        let events = Rc::new(RefCell::new(Vec::new()));
        let memory_alive = Rc::new(Cell::new(true));
        let target = spawn_under(
            context,
            LocalRuntime::<CustomQueue>::WORK_ID_INIT,
            Probe::new("target", Rc::clone(&events), Rc::clone(&memory_alive)),
        );
        let mut lease = unsafe { lease_child(target) }.unwrap();
        let target = lease.id().unwrap();
        assert!(target.into_inner() < 0);
        let child = spawn_under(
            context,
            target,
            Probe::new("child", Rc::clone(&events), Rc::clone(&memory_alive)),
        );
        assert!(child.into_inner() < 0);
        assert!(!saw_negative.get());

        lease.finish(true).unwrap();
        assert!(!saw_negative.get());
        drop(lease);
        memory_alive.set(false);
        drop(guard);
    }

    #[test]
    fn init_work_survives_repeated_block_on() {
        let runtime = runtime();
        assert_eq!(runtime.block_on(async { 1_u32 }), 1);
        assert_eq!(runtime.block_on(async { 2_u32 }), 2);
        assert_eq!(
            runtime.len(),
            LocalRuntime::<DefaultWorkQueue>::NUM_BUILTIN_WORKS
        );
    }
}
