use ::alloc::{ffi::CString, vec::Vec};

use crate::Limits;

/// An executable and its arguments, with no shell expansion or PATH lookup.
///
/// The environment is explicit; an empty vector supplies an empty environment.
/// Input and output are anonymous files, so a guest stays clear of the
/// caller's terminal and a runner stays clear of full-pipe deadlocks.
#[derive(Clone, Debug)]
pub struct Command {
    pub executable: CString,
    /// Arguments after `argv[0]`, which is the executable above.
    pub arguments: Vec<CString>,
    /// Entries in `NAME=value` form.
    pub environment: Vec<CString>,
    pub input: Vec<u8>,
    pub limits: Limits,
}

impl Command {
    /// Executes the command and reaps its child before returning.
    ///
    /// A deadline or output limit stops the entire process group. An `execve`
    /// error is returned as an error, separately from a guest exiting at 127.
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "x86_64"
        ),
    ))]
    #[inline]
    pub fn run(&self) -> crate::Result<Output> {
        crate::engine::Transport::execute(&crate::engine::LinuxTransport, self)
    }
}

/// Why the launched process stopped.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Exited(u8),
    Signaled(u8),
    TimedOut,
    OutputLimit,
}

impl Status {
    #[inline]
    pub const fn success(self) -> bool {
        matches!(self, Self::Exited(0))
    }
}

/// Captured output remains available when the guest fails or times out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    pub status: Status,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}
