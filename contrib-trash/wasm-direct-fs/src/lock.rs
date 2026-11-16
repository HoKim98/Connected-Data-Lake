//! Advisory locks on directory descriptors. Every instance and thread of the
//! guest opens its own descriptor, so the kernel serializes them all, and
//! the close of that descriptor releases its lock.

use core::time::Duration;

use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    fd::{IntoRawFd, RawFd},
    fs::FileOptions,
    result::Result,
};

use crate::{
    consts::{LOCK_EX, LOCK_NB, lock::ATTEMPTS},
    layout,
};

pub(crate) struct Lock(RawFd);

impl Lock {
    /// Locks the directory `path`; a missing directory comes into being
    /// first.
    pub(crate) async fn directory(path: &str) -> Result<Self> {
        cfg_select! {
            windows => {
                let (target, options) = {
                    // Windows byte-range locks operate on files. The reserved
                    // file has no row suffix and is excluded from logical table
                    // listings.
                    layout::mkdir(path).await?;
                    (
                        layout::path(&alloc::format!(
                            "{path}/.wasm-direct-lock"
                        ))?,
                        FileOptions::default().read_write().create(),
                    )
                };
            }
            _ => {
                let target = layout::path(path)?;
                let options = FileOptions::default().directory().read_only();
            }
        }
        let fd = match builtins::fs::open_file(&target, options).await {
            Err(error) if layout::missing(&error) => {
                layout::mkdir(path).await?;
                builtins::fs::open_file(&target, options).await?
            }
            opened => opened?,
        }
        .into_raw_fd();
        let mut attempt = 0;
        loop {
            match builtins::fs::flock(fd, LOCK_EX | LOCK_NB).await {
                Ok(()) => return Ok(Self(fd)),
                Err(error)
                    if *error.kind() == ErrorKind::WouldBlock
                        && attempt < ATTEMPTS =>
                {
                    attempt += 1;
                    let pause =
                        Duration::from_micros(u64::from(attempt.min(40)) * 50);
                    if let Err(error) = builtins::time::sleep(pause).await {
                        if let Err(error) = builtins::pipe::close(fd).await {
                            ::wasm_direct_core::tracing::warn!(
                                "failed to close a lock descriptor: {error}"
                            );
                        }
                        return Err(error);
                    }
                }
                Err(error) => {
                    if let Err(error) = builtins::pipe::close(fd).await {
                        ::wasm_direct_core::tracing::warn!(
                            "failed to close a lock descriptor: {error}"
                        );
                    }
                    if *error.kind() == ErrorKind::WouldBlock {
                        bail!(ResourceBusy, "directory lock wait limit");
                    }
                    return Err(error);
                }
            }
        }
    }

    /// Closes the descriptor: the lock goes with its last descriptor.
    pub(crate) async fn release(self) -> Result<()> {
        builtins::pipe::close(self.0).await
    }
}
