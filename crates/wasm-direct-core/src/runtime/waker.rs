use core::{
    ptr,
    task::{RawWaker, RawWakerVTable, Waker},
};

use super::work_id::RawWorkId;

static LOCAL_TASK_VTABLE: RawWakerVTable = {
    unsafe fn clone(_: *const ()) -> RawWaker {
        // When copying, we need to create a new kind of waker that contains
        // the current context information, since it can be called from
        // outside the current context.
        let work_id = super::abi::id() as usize as *const ();
        RawWaker::new(work_id, &GLOBAL_TASK_VTABLE)
    }

    unsafe fn wake(_: *const ()) {
        super::abi::wake_current()
    }

    unsafe fn wake_by_ref(_: *const ()) {
        super::abi::wake_current()
    }

    unsafe fn drop(_: *const ()) {
        // Garbage collection is handled by the Host.
    }

    RawWakerVTable::new(clone, wake, wake_by_ref, drop)
};

static GLOBAL_TASK_VTABLE: RawWakerVTable = {
    unsafe fn clone(work_id: *const ()) -> RawWaker {
        RawWaker::new(work_id, &GLOBAL_TASK_VTABLE)
    }

    unsafe fn wake(work_id: *const ()) {
        let work_id = work_id as usize as RawWorkId;
        super::abi::wake(work_id)
    }

    unsafe fn wake_by_ref(work_id: *const ()) {
        let work_id = work_id as usize as RawWorkId;
        super::abi::wake(work_id)
    }

    unsafe fn drop(_: *const ()) {}

    RawWakerVTable::new(clone, wake, wake_by_ref, drop)
};

/// Returns the current task's [`Waker`].
#[inline]
pub const fn current_waker<'a>() -> &'a Waker {
    // SAFETY: Valid data and vtable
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
