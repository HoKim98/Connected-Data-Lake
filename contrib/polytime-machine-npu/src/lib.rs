//! Direct NPU and TPU machine support, organized by vendor architecture.
//! Direct RNGD BF16 matrix/MLP and integer tensor emission; optional Linux
//! inference runtime. No external NPU compiler or CPU fallback is invoked.
#![cfg_attr(not(feature = "std"), no_std)]
pub mod arch;
pub mod error;
pub mod pci;
#[cfg(feature = "std")]
pub use arch::furiosa::device;
pub use arch::{Architecture, FuriosaArchitecture, WarboyConfig};
pub use error::{Error, Result};
