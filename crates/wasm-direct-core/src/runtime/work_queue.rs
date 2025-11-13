use core::fmt;

use super::work_id::{RawWorkId, WorkId};

/// A generic work queue for scheduling a runtime.
pub trait WorkQueue:
    crate::work_queue::WorkQueue<WorkId, RawWorkId> + fmt::Debug
{
}

impl<T> WorkQueue for T where
    T: crate::work_queue::WorkQueue<WorkId, RawWorkId> + fmt::Debug
{
}

// A proper work queue for the given environment.
pub(super) type DefaultWorkQueue = cfg_select! {
    feature = "alloc" => {
        crate::work_queue::FIFOWorkQueue<WorkId, RawWorkId>
    }
};

const _: () = {
    const fn _assert_work_queue_context<T: WorkQueue>() {}

    _assert_work_queue_context::<DefaultWorkQueue>()
};
