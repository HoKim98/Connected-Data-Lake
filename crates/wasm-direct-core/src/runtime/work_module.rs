use crate::result::Result;

use super::{work_handle::WorkHandle, work_id::WorkId};

/// A work module. The parent of this work is always the runtime.
pub trait WorkModule: WorkHandle {
    /// Starts the module. It is called only when this is spawned as a module.
    ///
    /// Be aware that the work context is **NOT** ready yet.
    ///
    /// Returns [`Ok`] if the module has started. Returns [`Err`] if the module
    /// has been failed to start.
    #[inline]
    fn start(&mut self, id: WorkId) -> Result<()> {
        #[allow(clippy::let_underscore_future)]
        let _ = id; // no-op
        Ok(())
    }
}
