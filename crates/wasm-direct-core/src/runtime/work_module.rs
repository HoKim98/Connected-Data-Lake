use crate::result::Result;

use super::{work_handle::WorkHandle, work_id::WorkId};

/// A work module. The parent of this work is always the runtime.
pub trait WorkModule: WorkHandle {
    /// Starts the module. It is called only when this is spawned as a module.
    ///
    /// Be aware that the work context is **NOT** ready yet.
    ///
    /// Returns [`Ok`] if the module has started. Returns [`Err`] if the module
    /// is failed to start.
    #[inline]
    fn start(&mut self, id: WorkId) -> Result<()> {
        #[expect(
            clippy::let_underscore_future,
            reason = "a `WorkId` is a future, and dropping it unawaited is \
                      what a module that starts nothing does"
        )]
        let _ = id;
        Ok(())
    }
}
