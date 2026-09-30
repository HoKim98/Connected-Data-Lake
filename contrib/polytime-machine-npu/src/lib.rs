//! Furiosa device discovery and architecture identity.
#![cfg_attr(not(feature = "std"), no_std)]
extern crate alloc;
pub mod arch;
pub mod error;
pub mod model_binary;
pub mod pci;
#[cfg(all(feature = "linux", target_os = "linux"))]
pub mod runtime;
#[cfg(feature = "std")]
pub use arch::furiosa::device;
pub use arch::{Architecture, FuriosaArchitecture, WarboyConfig};
pub use error::{Error, Result};
