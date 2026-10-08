//! The Furiosa RNGD machine: device discovery and architecture identity, the
//! compiler from PolyASM images to device stages (lifting, stage plans over
//! the target description, lowering), and the resident runtime.
#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub mod arch;
#[cfg(feature = "std")]
pub mod compiler;
mod consts;
pub mod error;
pub mod layout;
#[cfg(feature = "std")]
pub mod lift;
pub mod pci;
#[cfg(all(feature = "linux", target_os = "linux"))]
pub mod runtime;
#[cfg(feature = "std")]
pub mod schedule;
#[cfg(feature = "std")]
pub mod stage;
#[cfg(feature = "std")]
pub mod target;

#[cfg(feature = "std")]
pub use self::arch::furiosa::device;
pub use self::{
    arch::{Architecture, FuriosaArchitecture, WarboyConfig},
    error::{Error, Result},
};
