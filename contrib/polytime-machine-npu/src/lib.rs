//! The Furiosa RNGD machine: device discovery and architecture identity, the
//! compiler from PolyASM images to device stages (lifting, stage plans over
//! the target description, lowering), and the resident runtime.
#![cfg_attr(not(feature = "std"), no_std)]
extern crate alloc;
pub mod arch;
pub mod error;
pub mod layout;
pub mod pci;
#[cfg(feature = "std")]
pub mod stage;
#[cfg(feature = "std")]
pub mod compiler;
#[cfg(feature = "std")]
pub mod lift;
#[cfg(feature = "std")]
pub mod schedule;
#[cfg(feature = "std")]
pub mod target;
#[cfg(all(feature = "linux", target_os = "linux"))]
pub mod runtime;
#[cfg(feature = "std")]
pub use arch::furiosa::device;
pub use arch::{Architecture, FuriosaArchitecture, WarboyConfig};
pub use error::{Error, Result};
