//! Two sleep eDMAs of different length, on whichever engine loaded this guest.

#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

use core::time::Duration;

use wasm_direct_core::{builtins::time::sleep, export, result::Result};

/// The short wait.
const SHORT: Duration = Duration::from_secs(1);

/// The long wait, sixteen times [`SHORT`].
const LONG: Duration = Duration::from_secs(16);

/// Waits [`LONG`] out and returns.
///
/// The kernel holds the timer, so a guest that yields spends the same user
/// time here as it does in [`short`]: whatever grows with the wait is an
/// engine polling rather than waiting.
#[export(namespace = "sleep", name = "long")]
pub async fn long() -> Result<()> {
    sleep(LONG).await
}

/// Waits [`SHORT`] out and returns.
#[export(namespace = "sleep", name = "short")]
pub async fn short() -> Result<()> {
    sleep(SHORT).await
}
