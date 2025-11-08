#[cfg(debug_assertions)]
use std::sync::atomic;
use std::{
    borrow::Cow,
    cell::{RefCell, UnsafeCell},
    fmt,
    future::Future,
    hash::{Hash, Hasher},
    io,
    marker::{PhantomData, PhantomPinned},
    mem, ops, panic,
    pin::Pin,
    ptr,
    rc::Rc,
    task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
};

use futures::{FutureExt, future::FusedFuture};
use pin_project::pin_project;

use crate::{boxed::DynBox, dma::pool::DynJoinHandle};

#[cfg(debug_assertions)]
pub static TASK_PROFILER: TaskProfiler = TaskProfiler {
    count: atomic::AtomicIsize::new(0),
};

#[cfg(debug_assertions)]
#[derive(Debug)]
pub struct TaskProfiler {
    count: atomic::AtomicIsize,
}

#[cfg(debug_assertions)]
impl TaskProfiler {
    #[track_caller]
    pub fn assert_empty(&self) {
        let count = self.count.load(atomic::Ordering::SeqCst);
        assert_eq!(count, 0, "Task memory leak ({count} tasks left)")
    }

    #[allow(clippy::missing_safety_doc)]
    pub unsafe fn clear(&self) {
        self.count.store(0, atomic::Ordering::SeqCst);
    }

    fn alloc(&self) {
        self.count.fetch_add(1, atomic::Ordering::SeqCst);
    }

    fn dealloc(&self) {
        self.count.fetch_sub(1, atomic::Ordering::SeqCst);
    }
}

static VTABLE: RawWakerVTable = {
    unsafe fn clone(data: *const ()) -> RawWaker {
        {
            let ptr = data as *const TaskContext;
            unsafe { TaskBox::increment_strong_count(ptr) };
        }
        RawWaker::new(data, &VTABLE)
    }

    unsafe fn wake(data: *const ()) {
        // Consume the owned waker
        {
            let ptr = data as *const TaskContext;
            unsafe { TaskBox::decrement_strong_count(ptr) };
        }
    }

    unsafe fn wake_by_ref(_: *const ()) {}

    unsafe fn drop(data: *const ()) {
        {
            let ptr = data as *const TaskContext;
            unsafe { TaskBox::decrement_strong_count(ptr) };
        }
    }

    RawWakerVTable::new(clone, wake, wake_by_ref, drop)
};

type TaskBox<T> = ::std::sync::Arc<T>;
type TaskFuture<'a> = dyn Future<Output = DynBox> + Send + 'a;

#[derive(Debug)]
pub(crate) struct TaskPanicContext {
    cause: Cow<'static, str>,
}

impl fmt::Display for TaskPanicContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { cause: message } = self;
        write!(f, "{message}")
    }
}

impl ::core::error::Error for TaskPanicContext {}

pub(crate) enum TaskPoll<T> {
    Panic(TaskPanicContext),
    Ready(T),
    Yield,
}

#[cfg(debug_assertions)]
#[derive(Debug, Default)]
struct TaskDebugInfo {
    is_polling: bool,
    is_started: bool,
    ptr_self: *const TaskContext,
}

/// # Safety
///
/// It is sendable if `is_sendable` is enabled.
/// It is actually `!Sync`, but in the wild it is not synced at the same time.
///
pub struct TaskContext {
    __pin: PhantomPinned,
    #[cfg(debug_assertions)]
    debug_info: UnsafeCell<TaskDebugInfo>,
    future: UnsafeCell<Pin<Box<TaskFuture<'static>>>>,
    is_completed: UnsafeCell<bool>,
    is_sendable: bool,
}

unsafe impl Send for TaskContext {}
unsafe impl Sync for TaskContext {}

impl fmt::Debug for TaskContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let future = unsafe { Pin::get_ref(self.future.as_ref_unchecked().as_ref()) };

        let mut ctx = f.debug_struct("TaskContext");

        #[cfg(debug_assertions)]
        {
            let debug_info = unsafe { self.debug_info.as_ref_unchecked() };
            ctx.field("debug_info", debug_info);
        }

        ctx.field("future", &(future as *const _))
            .field("send", &self.is_sendable)
            .finish()
    }
}

impl TaskContext {
    #[inline]
    fn new<F>(future: F, is_sendable: bool) -> Self
    where
        F: Future,
    {
        type BoxedFuture<'a> = Pin<Box<TaskFuture<'a>>>;

        #[repr(transparent)]
        #[pin_project]
        struct TaskFutureImpl<T>(#[pin] T);

        /// # Safety
        ///
        /// This struct is controlled by the `send` parameter.
        ///
        unsafe impl<T> Send for TaskFutureImpl<T> {}

        impl<T> Future for TaskFutureImpl<T>
        where
            T: Future,
        {
            type Output = DynBox;

            #[inline]
            #[track_caller]
            fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
                let this = self.project();
                match this.0.poll(cx) {
                    Poll::Pending => Poll::Pending,
                    // SAFETY: The output type is known.
                    Poll::Ready(output) => Poll::Ready(unsafe { DynBox::new(output) }),
                }
            }
        }

        // Wrap the future into a task future
        let future: BoxedFuture<'_> = Box::pin(TaskFutureImpl(future));

        // SAFETY: Lifetime is controlled by the runtime.
        // - If `block_on` is called, the lifetime belongs to the task future.
        // - If `offload` or `spawn` is called, the lifetime should be `'static`.
        let future = unsafe {
            type Src<'a> = BoxedFuture<'a>;
            type Dst = BoxedFuture<'static>;
            mem::transmute::<Src, Dst>(future)
        };
        Self::with_boxed(future, is_sendable)
    }

    fn with_boxed(future: Pin<Box<TaskFuture<'static>>>, is_sendable: bool) -> Self {
        // Update the profiler
        #[cfg(debug_assertions)]
        {
            TASK_PROFILER.alloc();
        }

        Self {
            __pin: PhantomPinned,
            #[cfg(debug_assertions)]
            debug_info: UnsafeCell::default(),
            future: UnsafeCell::new(future),
            is_completed: UnsafeCell::new(false),
            is_sendable,
        }
    }

    #[cfg(debug_assertions)]
    const fn assert_complete(&self, completed: bool) {
        // SAFETY: The info is changed only by the executor.
        let debug_info = unsafe { self.debug_info.as_ref_unchecked() };
        let is_completed = unsafe { self.is_completed.as_ref_unchecked() };
        if *is_completed != completed {
            if completed {
                if debug_info.is_started {
                    panic!("Task is still running")
                }
            } else {
                panic!("Task is already completed")
            }
        }
        if debug_info.is_polling {
            panic!("Task is already being polled")
        }
    }

    /// # Safety
    ///
    /// [Task] should only be executed in a thread (**not thread-safe**).
    /// And [Task] should only be executed in the executor.
    ///
    pub(crate) const unsafe fn abort(&self) {
        #[cfg(debug_assertions)]
        {
            self.assert_complete(false);
        }

        // SAFETY: The info is changed only by the executor.
        let is_completed = unsafe { self.is_completed.as_mut_unchecked() };
        *is_completed = true;
    }

    /// # Safety
    ///
    /// [Task] should only be executed in a thread (**not thread-safe**).
    /// And [Task] should only be executed in the executor.
    ///
    pub(crate) const fn is_completed(&self) -> bool {
        // SAFETY: The info is changed only by the executor.
        unsafe { *self.is_completed.as_ref_unchecked() }
    }

    // /// # Safety
    // ///
    // /// [Task] should only be executed in a thread (**not thread-safe**).
    // /// And [Task] should only be executed in the executor.
    // ///
    // pub(crate) const fn is_sendable(&self) -> bool {
    //     #[cfg(debug_assertions)]
    //     {
    //         self.assert_complete(false);
    //     }
    //     self.send
    // }

    /// # Safety
    ///
    /// [Task] should only be executed in a thread (**not thread-safe**).
    /// And [Task] should only be executed in the executor.
    ///
    pub(crate) unsafe fn poll(&self, cx: &mut Context) -> TaskPoll<DynBox> {
        #[cfg(debug_assertions)]
        {
            self.assert_complete(false);

            // SAFETY: The debug info is changed only by the executor.
            let debug_info = unsafe { self.debug_info.as_mut_unchecked() };
            debug_assert_eq!(
                debug_info.ptr_self as *const (),
                cx.waker().data(),
                "Context does not have the target task"
            );
            debug_info.is_polling = true;
            debug_info.is_started = true;
        }

        // SAFETY: The task is scheduled by a local-threaded executor.
        let future = unsafe { self.future.as_mut_unchecked().as_mut() };
        let result = panic::catch_unwind(panic::AssertUnwindSafe(move || future.poll(cx)));

        #[cfg(debug_assertions)]
        {
            // SAFETY: The debug info is changed only by the executor.
            let debug_info = unsafe { self.debug_info.as_mut_unchecked() };
            debug_info.is_polling = false;
        }

        match result {
            Ok(Poll::Pending) => TaskPoll::Yield,
            Ok(Poll::Ready(output)) => {
                #[cfg(debug_assertions)]
                {
                    self.assert_complete(false);
                }

                // SAFETY: The info is changed only by the executor.
                let is_completed = unsafe { self.is_completed.as_mut_unchecked() };
                *is_completed = true;
                TaskPoll::Ready(output)
            }
            Err(payload) => {
                #[cfg(debug_assertions)]
                {
                    self.assert_complete(false);
                }

                // SAFETY: The info is changed only by the executor.
                let is_completed = unsafe { self.is_completed.as_mut_unchecked() };
                *is_completed = true;

                // Extract an error message from the payload
                let payload = match payload.downcast() {
                    Ok(s) => {
                        return TaskPoll::Panic(TaskPanicContext {
                            cause: Cow::Borrowed(*s),
                        });
                    }
                    Err(payload) => payload,
                };
                match payload.downcast() {
                    Ok(s) => TaskPoll::Panic(TaskPanicContext {
                        cause: Cow::Owned(*s),
                    }),
                    Err(_) => TaskPoll::Panic(TaskPanicContext {
                        cause: Cow::Borrowed("Unknown panic error has occurred"),
                    }),
                }
            }
        }
    }
}

#[cfg(debug_assertions)]
impl Drop for TaskContext {
    fn drop(&mut self) {
        self.assert_complete(true);

        // Update the profiler
        TASK_PROFILER.dealloc();
    }
}

pub(crate) struct Task(TaskBox<TaskContext>);

impl fmt::Debug for Task {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl ops::Deref for Task {
    type Target = TaskContext;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Task {
    pub(crate) fn new<F>(future: F, is_sendable: bool) -> Self
    where
        F: Future,
    {
        let ctx = TaskBox::new(TaskContext::new(future, is_sendable));

        #[cfg(debug_assertions)]
        {
            let ptr = TaskBox::as_ptr(&ctx);

            // SAFETY: The debug info is changed only by the executor.
            let debug_info = unsafe { ctx.debug_info.as_mut_unchecked() };
            debug_info.ptr_self = ptr;
        }

        Self(ctx)
    }

    /// Convert the task into a [Waker].
    /// The underlying data is kept in the heap memory.
    ///
    pub(crate) fn into_waker(self) -> Waker {
        let ptr = TaskBox::<TaskContext>::into_raw(self.0).cast();
        let waker = RawWaker::new(ptr, &VTABLE);
        unsafe { Waker::from_raw(waker) }
    }
}

#[derive(Copy, Clone)]
pub struct TaskRef<'a>(&'a TaskContext);

impl fmt::Debug for TaskRef<'_> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl ops::Deref for TaskRef<'_> {
    type Target = TaskContext;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.0
    }
}

impl PartialEq for TaskRef<'_> {
    fn eq(&self, other: &Self) -> bool {
        ptr::eq(self.0, other.0)
    }
}

impl Eq for TaskRef<'_> {}

impl Hash for TaskRef<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let ptr = self.0 as *const TaskContext;
        ptr.hash(state)
    }
}

impl<'a> TaskRef<'a> {
    unsafe fn from_raw(raw: *const TaskContext) -> Self {
        Self(unsafe { raw.as_ref_unchecked() })
    }

    pub(crate) unsafe fn from_waker_unchecked(waker: &'a Waker) -> Self {
        #[cfg(debug_assertions)]
        if !Self::is(waker) {
            let name = env!("CARGO_CRATE_NAME");
            panic!(
                "Task is running out of the {name:?} executor (hint: use functions in {name}::ops instead)"
            )
        }

        // SAFETY: Valid vtable
        unsafe { Self::from_raw(waker.data() as *mut _) }
    }

    pub(crate) fn is(waker: &Waker) -> bool {
        ::core::ptr::eq(waker.vtable(), &VTABLE)
    }

    pub(crate) fn to_waker(self) -> Waker {
        unsafe { TaskBox::increment_strong_count(self.0) };
        let data = (self.0 as *const TaskContext).cast();
        let vtable = &VTABLE;
        unsafe { Waker::from_raw(RawWaker::new(data, vtable)) }
    }
}

#[pin_project]
pub struct JoinHandle<T> {
    #[pin]
    inner: DynJoinHandle,
    output: PhantomData<T>,
}

impl<T> JoinHandle<T> {
    /// # Safety
    ///
    /// - This method should only be called by [crate::executor::Executor::offload].
    ///
    pub(crate) fn new(inner: DynJoinHandle) -> Self {
        Self {
            inner,
            output: PhantomData,
        }
    }
}

impl<T> Future for JoinHandle<T> {
    type Output = io::Result<T>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        match this.inner.poll(cx) {
            Poll::Pending => Poll::Pending,
            // SAFETY: The output type is known.
            Poll::Ready(Ok(output)) => Poll::Ready(Ok(unsafe { output.into_inner() })),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        }
    }
}

#[pin_project]
pub struct LocalJoinHandleInner<T> {
    completed: bool,
    output: Option<T>,
}

impl<T> LocalJoinHandleInner<T> {
    /// Create a new [LocalJoinHandleInner].
    ///
    #[inline]
    const fn new() -> Self {
        Self {
            completed: false,
            output: None,
        }
    }

    /// Store the output value.
    ///
    #[inline]
    fn send(&mut self, value: T) {
        self.completed = true;
        self.output = Some(value)
    }
}

impl<T> Future for LocalJoinHandleInner<T> {
    type Output = T;

    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        if *this.completed {
            let output = this.output.take().expect("already polled");
            Poll::Ready(output)
        } else {
            Poll::Pending
        }
    }
}

impl<T> FusedFuture for LocalJoinHandleInner<T> {
    #[inline]
    fn is_terminated(&self) -> bool {
        !self.completed
    }
}

#[pin_project]
pub(crate) struct LocalJoinHandleFuture<F>
where
    F: Future,
{
    #[pin]
    inner: F,
    handle: LocalJoinHandle<F::Output>,
}

impl<F> LocalJoinHandleFuture<F>
where
    F: Future,
{
    /// Create a new [LocalJoinHandleFuture].
    ///
    #[inline]
    const fn new(future: F, handle: LocalJoinHandle<F::Output>) -> Self {
        Self {
            inner: future,
            handle,
        }
    }
}

impl<F> Future for LocalJoinHandleFuture<F>
where
    F: Future,
{
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        match this.inner.poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(output) => {
                this.handle.send(output);
                Poll::Ready(())
            }
        }
    }
}

pub struct LocalJoinHandle<T>(Rc<RefCell<LocalJoinHandleInner<T>>>);

impl<T> Clone for LocalJoinHandle<T> {
    #[inline]
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> LocalJoinHandle<T> {
    /// Create a new [LocalJoinHandle] with given `future`.
    ///
    #[inline]
    pub(crate) fn spawn<F>(future: F) -> (LocalJoinHandleFuture<F>, Self)
    where
        F: Future<Output = T>,
    {
        let handle = Self(Rc::new(RefCell::new(LocalJoinHandleInner::new())));
        let future = LocalJoinHandleFuture::new(future, handle.clone());
        (future, handle)
    }

    /// Store the output value.
    ///
    #[inline]
    fn send(&self, value: T) {
        self.0.borrow_mut().send(value)
    }
}

impl<T> Future for LocalJoinHandle<T> {
    type Output = T;

    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.0.borrow_mut().poll_unpin(cx)
    }
}
