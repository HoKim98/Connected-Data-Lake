extern crate alloc;

use alloc::vec::Vec;

use crate::{error::bail, result::Result};

#[::wasm_direct_bindgen::attribute_interface_internal]
pub trait Process {
    /// Starts a process directly, without a shell, and returns its eDMA handle.
    #[inline]
    async fn spawn(
        &self,
        program: &str,
        args: &[&str],
        cwd: &str,
        stdout_path: &str,
        stderr_path: &str,
    ) -> Result<u64> {
        if args.len() > 128 {
            bail!(InvalidInput, "too many process arguments");
        }
        let mut argv = Vec::new();
        for arg in args {
            if arg.as_bytes().contains(&0) || arg.len() > 16_384 {
                bail!(InvalidInput, "invalid process argument");
            }
            argv.extend_from_slice(arg.as_bytes());
            argv.push(0);
        }
        if argv.len() > 65_536 {
            bail!(InvalidInput, "process arguments are too large");
        }
        unsafe {
            self.spawn_raw(
                program.as_ptr(),
                program.len() as u64,
                argv.as_ptr(),
                argv.len() as u64,
                cwd.as_ptr(),
                cwd.len() as u64,
                stdout_path.as_ptr(),
                stdout_path.len() as u64,
                stderr_path.as_ptr(),
                stderr_path.len() as u64,
            )
            .await
        }
    }

    /// # Safety
    ///
    /// Every pointer and length pair must refer to guest memory alive until
    /// completion. The host validates these ranges before reading them.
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
    ) -> Result<u64>;

    /// Returns -1 while running, -2 after a signal, or the normal exit code.
    async fn status(&self, id: u64) -> Result<i32>;

    /// Waits up to the deadline and leaves the process running on timeout.
    async fn wait(&self, id: u64, timeout_ms: u32) -> Result<i32>;

    /// Kills and reaps a running process, retaining its final status.
    async fn terminate(&self, id: u64) -> Result<()>;

    /// Removes a completed process handle.
    async fn release(&self, id: u64) -> Result<()>;
}
