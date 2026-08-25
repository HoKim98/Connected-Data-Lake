extern crate alloc;

use alloc::{boxed::Box, rc::Rc, vec};
use core::{
    cell::UnsafeCell,
    fmt, mem,
    pin::Pin,
    task::{RawWaker, RawWakerVTable, Waker},
};

use pin_project::pin_project;

use crate::{
    error::bail,
    primitive::{Primitive, ShortPrimitive},
    result::Result,
    ring::RawGuestRing,
    work_queue::GuestWorkQueue,
};

/// A single-threaded work queue.
pub struct LocalWorkQueue<T>(Rc<UnsafeCell<T>>);

impl<T> Clone for LocalWorkQueue<T> {
    #[inline]
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> fmt::Debug for LocalWorkQueue<T>
where
    T: fmt::Debug,
{
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.with(|inner| inner.fmt(f))
    }
}

impl<T> LocalWorkQueue<T> {
    /// Creates a new [`LocalWorkQueue`] with given `queue`.
    #[inline]
    pub fn new<E, U>(queue: T) -> Self
    where
        T: super::WorkQueue<E, U>,
        U: Primitive,
    {
        Self(Rc::new(UnsafeCell::new(queue)))
    }

    #[inline]
    fn with<'a, F, R>(&'a self, f: F) -> R
    where
        F: FnOnce(&T) -> R,
        R: 'a,
    {
        // SAFETY: thread-local access
        let this = unsafe { self.0.as_ref_unchecked() };
        f(this)
    }

    #[inline]
    fn with_mut<'a, F, R>(&'a self, f: F) -> R
    where
        F: FnOnce(Pin<&mut T>) -> R,
        R: 'a,
    {
        // SAFETY: thread-local access
        let this = unsafe { Pin::new_unchecked(self.0.as_mut_unchecked()) };
        f(this)
    }
}

impl<T, U> LocalWorkQueue<GuestWorkQueue<'_, T, U>> {
    /// Returns a raw guest ring pointer.
    #[inline]
    pub fn as_guest(&self) -> *const UnsafeCell<RawGuestRing<T, U>> {
        self.with(|inner| inner.as_guest())
    }
}

impl<E, T, U> super::WorkQueue<E, U> for LocalWorkQueue<T>
where
    T: super::WorkQueue<E, U>,
    U: Primitive,
{
    #[inline]
    fn capacity(&self) -> U {
        self.with(|inner| inner.capacity())
    }

    #[inline]
    fn dequeue(self: Pin<&mut Self>) -> Option<E> {
        self.with_mut(|inner| inner.dequeue())
    }

    #[inline]
    fn enqueue(self: Pin<&mut Self>, entry: E) -> Option<E> {
        self.with_mut(|inner| inner.enqueue(entry))
    }

    #[inline]
    unsafe fn enqueue_unchecked(self: Pin<&mut Self>, entry: E) {
        self.with_mut(|inner| unsafe { inner.enqueue_unchecked(entry) })
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.with(|inner| inner.is_empty())
    }

    #[inline]
    fn is_full(&self) -> bool {
        self.with(|inner| inner.is_full())
    }

    #[inline]
    fn len(&self) -> U {
        self.with(|inner| inner.len())
    }
}

#[derive(Copy, Clone, Debug)]
enum LocalWorkState {
    Idle,
    Enqueued,
    Suspended,
}

#[pin_project]
struct LocalWorkTableInner<T> {
    #[pin]
    queue: T,
    state: Box<[LocalWorkState]>,
}

/// A single-threaded work queue table.
pub struct LocalWorkTable<T>(Rc<UnsafeCell<LocalWorkTableInner<T>>>);

impl<T> Clone for LocalWorkTable<T> {
    #[inline]
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> fmt::Debug for LocalWorkTable<T>
where
    T: fmt::Debug,
{
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.with(|inner| inner.queue.fmt(f))
    }
}

impl<T> LocalWorkTable<T> {
    /// Creates a new [`LocalWorkTable`] with given `queue`.
    #[inline]
    pub fn new<E, U>(queue: T) -> Self
    where
        T: super::WorkQueue<E, U>,
        U: ShortPrimitive,
    {
        let capacity = queue.capacity();
        Self::with_capacity(queue, capacity)
    }

    /// Creates a new [`LocalWorkQueue`] with given `queue`.
    #[inline]
    pub fn with_capacity<E, U>(queue: T, capacity: U) -> Self
    where
        T: super::WorkQueue<E, U>,
        U: Primitive,
    {
        let capacity = queue.capacity().min(capacity).to_usize_or_max();
        Self(Rc::new(UnsafeCell::new(LocalWorkTableInner {
            queue,
            state: vec![LocalWorkState::Idle; capacity].into(),
        })))
    }

    /// Attempts to create a work table with the requested capacity.
    #[inline]
    pub fn try_with_capacity<E, U>(queue: T, capacity: U) -> Result<Self>
    where
        T: super::WorkQueue<E, U>,
        U: Primitive,
    {
        let capacity = queue.capacity().min(capacity).to_usize_or_max();
        let mut state = alloc::vec::Vec::new();
        if state.try_reserve_exact(capacity).is_err() {
            bail!(OutOfMemory, "cannot allocate local work table")
        }
        state.resize(capacity, LocalWorkState::Idle);
        Ok(Self(Rc::new(UnsafeCell::new(LocalWorkTableInner {
            queue,
            state: state.into(),
        }))))
    }

    #[inline]
    fn with<'a, F, R>(&'a self, f: F) -> R
    where
        F: FnOnce(&LocalWorkTableInner<T>) -> R,
        R: 'a,
    {
        // SAFETY: thread-local access
        let this = unsafe { self.0.as_ref_unchecked() };
        f(this)
    }

    #[inline]
    fn with_mut<'a, F, R>(&'a self, f: F) -> R
    where
        F: FnOnce(Pin<&mut LocalWorkTableInner<T>>) -> R,
        R: 'a,
    {
        // SAFETY: thread-local access
        let this = unsafe { Pin::new_unchecked(self.0.as_mut_unchecked()) };
        f(this)
    }
}

/// Returns the requested state-table allocation for `capacity` entries.
#[cfg(feature = "epipe-parser")]
#[inline]
pub(crate) const fn local_work_table_bytes(capacity: usize) -> Option<usize> {
    capacity.checked_mul(mem::size_of::<LocalWorkState>())
}

impl<T, U> LocalWorkTable<GuestWorkQueue<'_, T, U>> {
    /// Returns a raw guest ring pointer.
    #[inline]
    pub fn as_guest(&self) -> *const UnsafeCell<RawGuestRing<T, U>> {
        self.with(|inner| inner.queue.as_guest())
    }
}

impl<T> LocalWorkTable<T> {
    #[inline]
    unsafe fn wake_unchecked<E, U>(&self, entry: E)
    where
        E: super::WorkQueueEntry<U>,
        T: super::WorkQueue<E, U>,
        U: Primitive,
    {
        self.with_mut(|inner| {
            let this = inner.project();

            // get work `id`
            let id = entry.work_id();
            debug_assert!(id < this.queue.capacity());

            // do nothing if the entry was already submitted
            let id = unsafe { id.to_usize_unchecked() };
            let state = &mut this.state[id];
            if matches!(*state, LocalWorkState::Enqueued) {
                return;
            }
            *state = LocalWorkState::Enqueued;

            #[cfg(feature = "tracing-debug")]
            ::tracing::debug!("requeue");

            // enqueue
            // SAFETY: the queue is not full
            unsafe { this.queue.enqueue_unchecked(entry) }
        })
    }
}

impl<E, T, U> super::WorkTable<E, U> for LocalWorkTable<T>
where
    E: super::WorkQueueEntry<U>,
    T: super::WorkQueue<E, U>,
    U: Primitive,
{
    type Context<'a>
        = LocalWorkTableContext<'a, T>
    where
        Self: 'a;

    #[inline]
    fn capacity(&self) -> U {
        self.with(|inner| inner.queue.capacity())
    }

    #[inline]
    fn dequeue(self: Pin<&mut Self>) -> Option<E> {
        self.with_mut(|inner| {
            let mut this = inner.project();
            loop {
                // dequeue
                let entry = this.queue.as_mut().dequeue()?;

                // validate ID
                let id = entry.work_id();
                if id >= this.queue.capacity() {
                    continue;
                }

                // do nothing if the entry is suspended
                // SAFETY: valid `id`
                let state = &mut this.state[unsafe { id.to_usize_unchecked() }];
                if matches!(*state, LocalWorkState::Suspended) {
                    continue;
                }

                // return
                *state = LocalWorkState::Idle;
                break Some(entry);
            }
        })
    }

    #[inline]
    fn enter<'a>(self: Pin<&'a mut Self>) -> Self::Context<'a> {
        LocalWorkTableContext(self)
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.with(|inner| inner.queue.is_empty())
    }

    #[inline]
    fn is_full(&self) -> bool {
        self.with(|inner| inner.queue.is_full())
    }

    #[inline]
    fn len(&self) -> U {
        self.with(|inner| inner.queue.len())
    }
}

/// A single-threaded work queue context.
#[pin_project]
pub struct LocalWorkTableContext<'a, T>(Pin<&'a mut LocalWorkTable<T>>);

impl<T> fmt::Debug for LocalWorkTableContext<'_, T>
where
    T: fmt::Debug,
{
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl<E, T, U> super::WorkQueue<E, U> for LocalWorkTableContext<'_, T>
where
    E: super::WorkQueueEntry<U>,
    T: super::WorkQueue<E, U>,
    U: Primitive,
{
    #[inline]
    fn capacity(&self) -> U {
        super::WorkTable::capacity(&*self.0)
    }

    #[inline]
    fn dequeue(mut self: Pin<&mut Self>) -> Option<E> {
        super::WorkTable::dequeue(self.0.as_mut())
    }

    #[inline]
    unsafe fn enqueue_unchecked(self: Pin<&mut Self>, entry: E) {
        unsafe { self.0.wake_unchecked(entry) }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        super::WorkTable::is_empty(&*self.0)
    }

    #[inline]
    fn is_full(&self) -> bool {
        super::WorkTable::is_full(&*self.0)
    }

    #[inline]
    fn len(&self) -> U {
        super::WorkTable::len(&*self.0)
    }
}

impl<T> LocalWorkTableContext<'_, T> {
    /// Creates a [`Waker`].
    #[inline]
    pub fn create_waker<E, U>(&self, entry: E) -> Waker
    where
        E: super::WorkQueueEntry<U> + Copy,
        T: super::WorkQueue<E, U>,
        U: Primitive,
    {
        struct RawWorkEntry<E, T> {
            data: E,
            work_queue: LocalWorkTable<T>,
            vtable: RawWakerVTable,
        }

        impl<E, T> RawWorkEntry<E, T> {
            #[inline]
            fn vtable(self: &Rc<Self>) -> &'static RawWakerVTable {
                // SAFETY: the vtable's lifetime was bound to the container.
                unsafe { (&raw const self.vtable).as_ref_unchecked() }
            }

            #[inline]
            fn wake<U>(&self)
            where
                E: super::WorkQueueEntry<U> + Copy,
                T: super::WorkQueue<E, U>,
                U: Primitive,
            {
                // SAFETY: The entry is not in the queue yet. This means that
                // there is at least one free space.
                unsafe { self.work_queue.wake_unchecked(self.data) }
            }
        }

        let vtable = {
            unsafe fn clone<E, T>(this: *const ()) -> RawWaker {
                unsafe {
                    let entry = Rc::from_raw(this.cast::<RawWorkEntry<E, T>>());
                    let vtable = entry.vtable();
                    let _ = mem::ManuallyDrop::new(entry.clone()); // increase refcnt
                    let _ = mem::ManuallyDrop::new(entry); // keep refcnt
                    RawWaker::new(this, vtable)
                }
            }

            unsafe fn wake<E, T, U>(this: *const ())
            where
                E: super::WorkQueueEntry<U> + Copy,
                T: super::WorkQueue<E, U>,
                U: Primitive,
            {
                unsafe {
                    let entry = Rc::from_raw(this.cast::<RawWorkEntry<E, T>>());
                    entry.wake()
                }
            }

            unsafe fn wake_by_ref<E, T, U>(this: *const ())
            where
                E: super::WorkQueueEntry<U> + Copy,
                T: super::WorkQueue<E, U>,
                U: Primitive,
            {
                unsafe {
                    let entry = Rc::from_raw(this.cast::<RawWorkEntry<E, T>>());
                    entry.wake();
                    let _ = mem::ManuallyDrop::new(entry); // keep refcnt
                }
            }

            unsafe fn drop<E, T>(this: *const ()) {
                unsafe {
                    let entry = Rc::from_raw(this.cast::<RawWorkEntry<E, T>>());
                    mem::drop(entry)
                }
            }

            RawWakerVTable::new(
                clone::<E, T>,
                wake::<E, T, U>,
                wake_by_ref::<E, T, U>,
                drop::<E, T>,
            )
        };

        // create a waker
        let entry = Rc::new(RawWorkEntry {
            data: entry,
            work_queue: LocalWorkTable(self.0.0.clone()),
            vtable,
        });
        let vtable = entry.vtable();
        let data = Rc::into_raw(entry).cast::<()>();

        // SAFETY: valid data pointer and vtable
        unsafe { Waker::new(data, vtable) }
    }

    /// Suspends scheduling an entry. Returns `true` if the entry is suspended.
    ///
    /// # Safety
    ///
    /// The `id` must be valid.
    #[inline]
    #[must_use]
    pub unsafe fn suspend<E, U>(self: Pin<&mut Self>, id: U) -> bool
    where
        T: super::WorkQueue<E, U>,
        U: Primitive,
    {
        self.0.with_mut(|inner| {
            let this = inner.project();
            if let Some(state) =
                this.state.get_mut(unsafe { id.to_usize_unchecked() })
            {
                let will_wake = matches!(*state, LocalWorkState::Enqueued);
                *state = LocalWorkState::Suspended;

                #[cfg(feature = "tracing-debug")]
                ::tracing::debug!("suspended");

                will_wake
            } else {
                false
            }
        })
    }

    /// Returns `true` if the corresponding `id` is queued.
    ///
    /// # Safety
    ///
    /// The `id` must be valid.
    #[inline]
    pub unsafe fn will_wake<E, U>(&self, id: U) -> bool
    where
        T: super::WorkQueue<E, U>,
        U: Primitive,
    {
        self.0.with(|inner| {
            let state = inner.state.get(unsafe { id.to_usize_unchecked() });
            matches!(state, Some(LocalWorkState::Enqueued))
        })
    }
}

#[cfg(test)]
mod allocation_tests {
    use crate::{
        error::ErrorKind,
        work_queue::{FIFOWorkQueue, LocalWorkTable},
    };

    #[test]
    fn huge_state_table_is_a_typed_error() {
        let queue = FIFOWorkQueue::<usize, usize>::default();
        let error =
            LocalWorkTable::try_with_capacity(queue, usize::MAX).unwrap_err();
        assert_eq!(error.kind(), &ErrorKind::OutOfMemory);
    }
}
