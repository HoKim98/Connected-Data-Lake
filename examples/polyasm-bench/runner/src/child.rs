//! Runs one child process to its exit status, pinned and under a deadline.

use std::{
    io,
    os::unix::process::{CommandExt, ExitStatusExt},
    process::{Child, Command, ExitStatus},
    thread,
    time::{Duration, Instant},
};

use crate::consts::{GRACE, POLL, SIGNALED};

/// The core, and the NUMA node where one is named, a measured child runs on.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Pin {
    /// The physical CPU the child is bound to.
    pub(crate) cpu: usize,

    /// The NUMA node the child allocates from.
    pub(crate) node: Option<usize>,
}

impl Pin {
    /// Binds `command`'s child to this core and node between `fork` and
    /// `exec`, so this process keeps the affinity its caller gave it.
    ///
    /// The memory policy is the `set_mempolicy` system call, reached through
    /// `syscall` directly, exactly as `numactl --membind` reaches it.
    pub(crate) fn apply(self, command: &mut Command) {
        let Self { cpu, node } = self;
        // SAFETY: the hook runs in the forked child before `exec` and calls
        // only `sched_setaffinity` and `syscall`, both async-signal-safe.
        unsafe {
            command.pre_exec(move || {
                let mut set: ::libc::cpu_set_t = ::std::mem::zeroed();
                ::libc::CPU_ZERO(&mut set);
                ::libc::CPU_SET(cpu, &mut set);
                let size = size_of::<::libc::cpu_set_t>();
                if ::libc::sched_setaffinity(0, size, &set) != 0 {
                    return Err(io::Error::last_os_error());
                }
                let Some(node) = node else {
                    return Ok(());
                };
                let mask = 1_u64 << node;
                let nodes = ::libc::c_ulong::from(u64::BITS + 1);
                let bound = ::libc::syscall(
                    ::libc::SYS_set_mempolicy,
                    ::libc::MPOL_BIND,
                    &raw const mask,
                    nodes,
                );
                if bound != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
}

/// Runs `command` to completion and answers its exit status, asking it to
/// leave once `limit` passes and killing it once [`GRACE`] passes after
/// that.
pub(crate) fn wait(mut command: Command, limit: Duration) -> io::Result<i32> {
    ::wasm_direct_core::tracing::info!(?command, "running");
    let mut child = command.spawn()?;
    if let Some(status) = settle(&mut child, limit)? {
        return Ok(code(status));
    }
    signal(&child, ::libc::SIGTERM);
    if let Some(status) = settle(&mut child, GRACE)? {
        return Ok(code(status));
    }
    signal(&child, ::libc::SIGKILL);
    Ok(code(child.wait()?))
}

/// Answers the child's status once it exits within `limit`.
fn settle(
    child: &mut Child,
    limit: Duration,
) -> io::Result<Option<ExitStatus>> {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        thread::sleep(POLL);
    }
}

/// Sends `number` to one child whose status this process has yet to
/// collect.
fn signal(child: &Child, number: ::libc::c_int) {
    let Ok(pid) = ::libc::pid_t::try_from(child.id()) else {
        return;
    };
    // SAFETY: the child is unreaped, so its identifier names it alone.
    unsafe { ::libc::kill(pid, number) };
}

/// Answers the exit status a finished child reports: its code, or the
/// shell's `128 + signal` for a child a signal stopped.
fn code(status: ExitStatus) -> i32 {
    match status.code() {
        Some(code) => code,
        None => status.signal().map_or(1, |number| SIGNALED + number),
    }
}
