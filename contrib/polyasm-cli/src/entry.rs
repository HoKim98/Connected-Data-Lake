#[cfg(not(test))]
use alloc::{format, vec::Vec};

#[cfg(not(test))]
use crate::error::{Error, Result};

#[cfg(target_arch = "aarch64")]
#[path = "entry/aarch64.rs"]
mod architecture;
#[cfg(target_arch = "riscv64")]
#[path = "entry/riscv64.rs"]
mod architecture;
#[cfg(target_arch = "x86_64")]
#[path = "entry/x86_64.rs"]
mod architecture;

/// Executes the CLI from the Linux process entry stack and terminates it.
///
/// # Safety
///
/// `initial_stack` must satisfy [`polyasm_runtime::linux::arguments`]. This
/// function must be entered directly from the Linux ELF process entry point.
#[cfg(not(test))]
#[unsafe(export_name = "__polyasm_cli_start")]
pub(super) unsafe extern "C" fn start(initial_stack: *const usize) -> ! {
    let result = run(initial_stack);
    let status = match result {
        Ok(()) => 0,
        Err(error) => {
            let message = format!("polytime: {error}\n");
            let _ = polyasm_runtime::linux::write_stderr(message.as_bytes());
            1
        }
    };
    polyasm_runtime::linux::exit(status)
}

#[cfg(not(test))]
fn run(initial_stack: *const usize) -> Result<()> {
    // SAFETY: Forwarded from `start` without modifying the initial stack.
    let arguments =
        unsafe { polyasm_runtime::linux::arguments(initial_stack) }?
            .collect::<wasm_direct_core::result::Result<Vec<_>>>()
            .map_err(Error::from)?;
    crate::run(arguments)
}
