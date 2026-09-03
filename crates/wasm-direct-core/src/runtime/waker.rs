use core::{
    ptr,
    task::{RawWaker, RawWakerVTable, Waker},
};

use super::work_id::RawWorkId;
use crate::primitive::{ShortPrimitive, SplitPrimitive, U64Primitive};

/// Carries a work id into the data word a [`RawWaker`] holds.
///
/// That word is an opaque `*const ()` the standard library never
/// dereferences, and what this runtime puts there is a work id rather than an
/// address, so it carries no provenance and names no allocation. The pair
/// below is one fact written forwards and backwards: the id widens to the
/// word here and is read back at its own width there, and nothing but an id
/// ever lives in between.
#[inline]
const fn into_waker_data(work_id: RawWorkId) -> *const () {
    ptr::without_provenance(work_id.to_isize().cast_unsigned())
}

/// Reads back the work id [`into_waker_data`] put in the word.
#[inline]
fn from_waker_data(data: *const ()) -> RawWorkId {
    data.addr().to_u64().low_half().cast_signed()
}

static LOCAL_TASK_VTABLE: RawWakerVTable = {
    unsafe fn clone(_: *const ()) -> RawWaker {
        // Copying creates a new kind of waker that contains
        // the current context information, since it can be called from
        // outside the current context.
        let work_id = into_waker_data(super::abi::id());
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
        super::abi::wake(from_waker_data(work_id))
    }

    unsafe fn wake_by_ref(work_id: *const ()) {
        super::abi::wake(from_waker_data(work_id))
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
