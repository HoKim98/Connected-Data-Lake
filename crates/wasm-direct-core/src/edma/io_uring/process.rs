use crate::{edma::link::LinkOptions, result::Result};

impl crate::builtins::process::Process for super::LocalIoUring {
    const __SPAWN_RAW_OPTIONS: LinkOptions = LinkOptions::FORCE_BLOCKING;
    const __STATUS_OPTIONS: LinkOptions = LinkOptions::FORCE_BLOCKING;
    const __WAIT_OPTIONS: LinkOptions = LinkOptions::FORCE_BLOCKING;
    const __TERMINATE_OPTIONS: LinkOptions = LinkOptions::FORCE_BLOCKING;
    const __RELEASE_OPTIONS: LinkOptions = LinkOptions::FORCE_BLOCKING;

    #[inline]
    async unsafe fn spawn_raw(
        &self,
        program_ptr: *const u8,
        program_len: u64,
        argv_ptr: *const u8,
        argv_len: u64,
        cwd_ptr: *const u8,
        cwd_len: u64,
        stdout_ptr: *const u8,
        stdout_len: u64,
        stderr_ptr: *const u8,
        stderr_len: u64,
    ) -> Result<u64> {
        unsafe {
            crate::edma::blocking::process::spawn_raw(
                program_ptr,
                program_len,
                argv_ptr,
                argv_len,
                cwd_ptr,
                cwd_len,
                stdout_ptr,
                stdout_len,
                stderr_ptr,
                stderr_len,
            )
        }
    }

    #[inline]
    async fn status(&self, id: u64) -> Result<i32> {
        crate::edma::blocking::process::status(id)
    }

    #[inline]
    async fn wait(&self, id: u64, timeout_ms: u32) -> Result<i32> {
        crate::edma::blocking::process::wait(id, timeout_ms)
    }

    #[inline]
    async fn terminate(&self, id: u64) -> Result<()> {
        crate::edma::blocking::process::terminate(id)
    }

    #[inline]
    async fn release(&self, id: u64) -> Result<()> {
        crate::edma::blocking::process::release(id)
    }
}
