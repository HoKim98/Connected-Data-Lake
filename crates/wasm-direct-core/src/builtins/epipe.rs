use core::cell::UnsafeCell;

use crate::{
    epipe::{EPipeEntry, EPipeSize, RawLazyGraph},
    result::Result,
    ring::RawGuestRing,
};

#[::wasm_direct_bindgen::attribute_interface_internal]
pub trait EPipe {
    /// Runs a command whose elements and buffers all reside on the host.
    ///
    /// # Safety
    ///
    /// The pointer's position, alignment, and size must be valid. Otherwise,
    /// it will be trapped in an isolated environment. In a non-isolated
    /// environment, unexpected behavior will occur.
    async unsafe fn run_host_raw(
        &self,
        command_ptr: *const u8,
        command_len: EPipeSize,
    ) -> Result<()>;

    /// Spawns an `ePipe` with given command and buffers.
    ///
    /// # Safety
    ///
    /// The pointer's position, alignment, and size must be valid. Otherwise, it
    /// will be trapped in an isolated environment. In a non-isolated
    /// environment, unexpected behavior will occur.
    async unsafe fn spawn_raw(
        &self,
        command_ptr: *const u8,
        command_len: EPipeSize,
        bufs_ptr: *mut u64,
        bufs_len: EPipeSize,
        graph_ptr: *const RawLazyGraph<EPipeSize>,
        cq_ptr: *const UnsafeCell<RawGuestRing<EPipeEntry, EPipeSize>>,
        sq_ptr: *const UnsafeCell<RawGuestRing<EPipeEntry, EPipeSize>>,
    ) -> Result<()>;
}
