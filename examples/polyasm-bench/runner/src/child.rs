//! Runs one child process to its exit status.

use std::{
    io,
    os::unix::process::ExitStatusExt,
    process::{Command, ExitStatus},
};

use crate::consts::SIGNALED;

/// Runs `command` to completion and answers its exit status.
pub(crate) fn status(mut command: Command) -> io::Result<i32> {
    ::wasm_direct_core::tracing::info!(?command, "running");
    Ok(code(command.status()?))
}

/// Answers the exit status a finished child reports: its code, or the
/// shell's `128 + signal` for a child a signal stopped.
fn code(status: ExitStatus) -> i32 {
    match status.code() {
        Some(code) => code,
        None => status.signal().map_or(1, |number| SIGNALED + number),
    }
}
