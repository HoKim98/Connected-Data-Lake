//! Direct NPU and TPU machine support, organized by vendor architecture.
//! No external NPU compiler is invoked. Tensor emission and inference are
//! under development; image and transport tests alone do not prove them.
#![cfg_attr(not(feature = "std"), no_std)]
pub mod arch;
pub mod error;
pub mod pci;
#[cfg(feature = "std")]
pub use arch::furiosa::device;
pub use arch::{Architecture, FuriosaArchitecture, WarboyConfig};
pub use error::{Error, Result};
