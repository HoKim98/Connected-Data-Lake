#[cfg(feature = "runtime")]
extern crate alloc;

#[cfg(all(feature = "runtime", not(target_has_atomic = "ptr")))]
use alloc::{
    rc::{Rc, Weak},
    vec::Vec,
};
#[cfg(all(feature = "runtime", target_has_atomic = "ptr"))]
use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
#[cfg(all(feature = "runtime", not(target_has_atomic = "ptr")))]
use core::cell::Cell;
#[cfg(all(feature = "runtime", target_has_atomic = "ptr"))]
use core::hint;
#[cfg(feature = "runtime")]
use core::{cell::UnsafeCell, mem};
use core::{
    ptr,
    task::{RawWaker, RawWakerVTable, Waker},
};

#[cfg(all(feature = "runtime", target_has_atomic = "ptr"))]
use portable_atomic::{AtomicBool, Ordering};

#[cfg(not(feature = "runtime"))]
use super::work_id::RawWorkId;
#[cfg(feature = "runtime")]
use super::work_id::WorkId;

#[cfg(feature = "runtime")]
pub(super) struct WakeToken {
    id: WorkId,
    runtime_generation: u64,
    work_generation: u64,
    #[cfg(target_has_atomic = "ptr")]
    inbox: Weak<WakeInbox>,
    #[cfg(not(target_has_atomic = "ptr"))]
    inbox: Weak<WakeInbox>,
    #[cfg(target_has_atomic = "ptr")]
    queued: AtomicBool,
}

#[cfg(feature = "runtime")]
impl WakeToken {
    #[inline]
    pub(super) const fn id(&self) -> WorkId {
        self.id
    }

    #[inline]
    pub(super) const fn runtime_generation(&self) -> u64 {
        self.runtime_generation
    }

    #[inline]
    pub(super) const fn work_generation(&self) -> u64 {
        self.work_generation
    }
}

#[cfg(all(feature = "runtime", target_has_atomic = "ptr"))]
pub(super) struct WakeTokenRef(Arc<WakeToken>);

#[cfg(all(feature = "runtime", not(target_has_atomic = "ptr")))]
pub(super) struct WakeTokenRef(Rc<WakeToken>);

#[cfg(feature = "runtime")]
impl Clone for WakeTokenRef {
    fn clone(&self) -> Self {
        cfg_select! {
            target_has_atomic = "ptr" => Self(Arc::clone(&self.0)),
            _ => Self(Rc::clone(&self.0)),
        }
    }
}

#[cfg(feature = "runtime")]
impl ::core::fmt::Debug for WakeTokenRef {
    fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
        f.debug_struct("WakeToken")
            .field("id", &self.0.id)
            .field("runtime_generation", &self.0.runtime_generation)
            .field("work_generation", &self.0.work_generation)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "runtime")]
impl WakeTokenRef {
    #[inline]
    pub(super) fn id(&self) -> WorkId {
        self.0.id()
    }

    #[inline]
    pub(super) fn runtime_generation(&self) -> u64 {
        self.0.runtime_generation()
    }

    #[inline]
    pub(super) fn work_generation(&self) -> u64 {
        self.0.work_generation()
    }

    #[cfg(target_has_atomic = "ptr")]
    fn enqueue(self) {
        if self.0.queued.swap(true, Ordering::AcqRel) {
            return;
        }
        let Some(inbox) = self.0.inbox.upgrade() else {
            self.0.queued.store(false, Ordering::Release);
            return;
        };
        inbox.enqueue(self)
    }

    #[cfg(not(target_has_atomic = "ptr"))]
    fn enqueue(self) {
        let Some(inbox) = self.0.inbox.upgrade() else {
            return;
        };
        if inbox.closed.get() {
            return;
        }
        // SAFETY: Targets without pointer atomics have no concurrent threads.
        unsafe { inbox.queue.as_mut_unchecked().push(self) }
    }

    #[cfg(target_has_atomic = "ptr")]
    #[inline]
    pub(super) fn release(&self) {
        self.0.queued.store(false, Ordering::Release)
    }

    #[cfg(not(target_has_atomic = "ptr"))]
    #[inline]
    pub(super) fn release(&self) {}

    #[inline]
    fn into_raw(self) -> *const () {
        cfg_select! {
            target_has_atomic = "ptr" => Arc::into_raw(self.0).cast(),
            _ => Rc::into_raw(self.0).cast(),
        }
    }

    #[inline]
    unsafe fn clone_raw(data: *const ()) -> Self {
        cfg_select! {
            target_has_atomic = "ptr" => unsafe {
                Arc::increment_strong_count(data.cast::<WakeToken>());
                Self(Arc::from_raw(data.cast::<WakeToken>()))
            },
            _ => unsafe {
                Rc::increment_strong_count(data.cast::<WakeToken>());
                Self(Rc::from_raw(data.cast::<WakeToken>()))
            },
        }
    }

    #[inline]
    unsafe fn from_raw(data: *const ()) -> Self {
        cfg_select! {
            target_has_atomic = "ptr" => unsafe {
                Self(Arc::from_raw(data.cast::<WakeToken>()))
            },
            _ => unsafe {
                Self(Rc::from_raw(data.cast::<WakeToken>()))
            },
        }
    }
}

#[cfg(all(feature = "runtime", target_has_atomic = "ptr"))]
struct WakeInboxLock<'a>(&'a WakeInbox);

#[cfg(all(feature = "runtime", target_has_atomic = "ptr"))]
impl Drop for WakeInboxLock<'_> {
    fn drop(&mut self) {
        self.0.locked.store(false, Ordering::Release)
    }
}

#[cfg(all(feature = "runtime", target_has_atomic = "ptr"))]
struct WakeInbox {
    closed: AtomicBool,
    locked: AtomicBool,
    queue: UnsafeCell<Vec<WakeTokenRef>>,
    runtime_generation: u64,
}

#[cfg(all(feature = "runtime", not(target_has_atomic = "ptr")))]
struct WakeInbox {
    closed: Cell<bool>,
    queue: UnsafeCell<Vec<WakeTokenRef>>,
    runtime_generation: u64,
}

#[cfg(all(feature = "runtime", target_has_atomic = "ptr"))]
unsafe impl Send for WakeInbox {}
#[cfg(all(feature = "runtime", target_has_atomic = "ptr"))]
unsafe impl Sync for WakeInbox {}

#[cfg(all(feature = "runtime", target_has_atomic = "ptr"))]
impl WakeInbox {
    fn lock(&self) -> WakeInboxLock<'_> {
        while self
            .locked
            .compare_exchange_weak(
                false,
                true,
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .is_err()
        {
            hint::spin_loop()
        }
        WakeInboxLock(self)
    }

    fn enqueue(&self, token: WakeTokenRef) {
        let _guard = self.lock();
        if self.closed.load(Ordering::Acquire) {
            token.release();
            return;
        }
        // SAFETY: `queue` is protected by `locked`.
        unsafe { self.queue.as_mut_unchecked().push(token) }
    }

    fn take(&self, close: bool) -> Vec<WakeTokenRef> {
        let _guard = self.lock();
        if close {
            self.closed.store(true, Ordering::Release)
        }
        // SAFETY: `queue` is protected by `locked`.
        unsafe { mem::take(self.queue.as_mut_unchecked()) }
    }
}

#[cfg(all(feature = "runtime", target_has_atomic = "ptr"))]
pub(super) struct WakeInboxOwner(Arc<WakeInbox>);

#[cfg(all(feature = "runtime", not(target_has_atomic = "ptr")))]
pub(super) struct WakeInboxOwner(Rc<WakeInbox>);

#[cfg(feature = "runtime")]
impl ::core::fmt::Debug for WakeInboxOwner {
    fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
        f.debug_struct("WakeInbox")
            .field("runtime_generation", &self.runtime_generation())
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "runtime")]
impl WakeInboxOwner {
    pub(super) fn new(runtime_generation: u64) -> Self {
        cfg_select! {
            target_has_atomic = "ptr" => Self(Arc::new(WakeInbox {
                closed: AtomicBool::new(false),
                locked: AtomicBool::new(false),
                queue: UnsafeCell::new(Vec::new()),
                runtime_generation,
            })),
            _ => Self(Rc::new(WakeInbox {
                closed: Cell::new(false),
                queue: UnsafeCell::new(Vec::new()),
                runtime_generation,
            })),
        }
    }

    #[inline]
    fn runtime_generation(&self) -> u64 {
        cfg_select! {
            target_has_atomic = "ptr" => self.0.runtime_generation,
            _ => self.0.runtime_generation,
        }
    }

    pub(super) fn token(
        &self,
        id: WorkId,
        work_generation: u64,
    ) -> WakeTokenRef {
        cfg_select! {
            target_has_atomic = "ptr" => WakeTokenRef(Arc::new(WakeToken {
                id,
                runtime_generation: self.0.runtime_generation,
                work_generation,
                inbox: Arc::downgrade(&self.0),
                queued: AtomicBool::new(false),
            })),
            _ => WakeTokenRef(Rc::new(WakeToken {
                id,
                runtime_generation: self.0.runtime_generation,
                work_generation,
                inbox: Rc::downgrade(&self.0),
            })),
        }
    }

    pub(super) fn close(&self) -> Vec<WakeTokenRef> {
        cfg_select! {
            target_has_atomic = "ptr" => self.0.take(true),
            _ => {
                self.0.closed.set(true);
                unsafe { mem::take(self.0.queue.as_mut_unchecked()) }
            },
        }
    }

    pub(super) fn drain(&self) -> Vec<WakeTokenRef> {
        cfg_select! {
            target_has_atomic = "ptr" => self.0.take(false),
            _ => unsafe { mem::take(self.0.queue.as_mut_unchecked()) },
        }
    }
}

static LOCAL_TASK_VTABLE: RawWakerVTable = {
    unsafe fn clone(_: *const ()) -> RawWaker {
        #[cfg(feature = "runtime")]
        {
            let token = super::local_runtime::capture_wake_token();
            return RawWaker::new(token.into_raw(), &GLOBAL_TASK_VTABLE);
        }
        #[cfg(not(feature = "runtime"))]
        {
            let work_id = super::abi::id() as usize as *const ();
            RawWaker::new(work_id, &GLOBAL_TASK_VTABLE)
        }
    }

    unsafe fn wake(_: *const ()) {
        super::abi::wake_current()
    }

    unsafe fn wake_by_ref(_: *const ()) {
        super::abi::wake_current()
    }

    unsafe fn drop(_: *const ()) {}

    RawWakerVTable::new(clone, wake, wake_by_ref, drop)
};

#[cfg(feature = "runtime")]
fn dispatch(token: WakeTokenRef) {
    if super::local_runtime::wake_token(&token) {
        token.release()
    } else {
        token.enqueue()
    }
}

static GLOBAL_TASK_VTABLE: RawWakerVTable = {
    unsafe fn clone(data: *const ()) -> RawWaker {
        #[cfg(feature = "runtime")]
        {
            if data.is_null() {
                return RawWaker::new(data, &GLOBAL_TASK_VTABLE);
            }
            let token = unsafe { WakeTokenRef::clone_raw(data) };
            return RawWaker::new(token.into_raw(), &GLOBAL_TASK_VTABLE);
        }
        #[cfg(not(feature = "runtime"))]
        RawWaker::new(data, &GLOBAL_TASK_VTABLE)
    }

    unsafe fn wake(data: *const ()) {
        #[cfg(feature = "runtime")]
        {
            if !data.is_null() {
                dispatch(unsafe { WakeTokenRef::from_raw(data) })
            }
        }
        #[cfg(not(feature = "runtime"))]
        {
            let work_id = data as usize as RawWorkId;
            super::abi::wake(work_id)
        }
    }

    unsafe fn wake_by_ref(data: *const ()) {
        #[cfg(feature = "runtime")]
        {
            if !data.is_null() {
                dispatch(unsafe { WakeTokenRef::clone_raw(data) })
            }
        }
        #[cfg(not(feature = "runtime"))]
        {
            let work_id = data as usize as RawWorkId;
            super::abi::wake(work_id)
        }
    }

    unsafe fn drop(data: *const ()) {
        #[cfg(feature = "runtime")]
        if !data.is_null() {
            ::core::mem::drop(unsafe { WakeTokenRef::from_raw(data) })
        }
        #[cfg(not(feature = "runtime"))]
        let _ = data;
    }

    RawWakerVTable::new(clone, wake, wake_by_ref, drop)
};

/// Returns the current task's [`Waker`].
#[inline]
pub const fn current_waker<'a>() -> &'a Waker {
    // SAFETY: Valid data and vtable.
    static WAKER: Waker = unsafe {
        let data = ptr::null();
        Waker::new(data, &LOCAL_TASK_VTABLE)
    };
    &WAKER
}

/// Returns `true` if the waker only handles the current work.
#[inline]
pub fn is_local_waker(waker: &Waker) -> bool {
    waker.vtable() == &LOCAL_TASK_VTABLE
}
