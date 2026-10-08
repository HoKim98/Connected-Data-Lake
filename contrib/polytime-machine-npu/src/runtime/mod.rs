//! Resident model execution through the authored RNGD driver.

pub mod backend;
pub mod claim;
pub mod driver;
pub mod efficiency;
pub mod linear;
pub mod resident;
pub mod wire;
pub mod pe_bootstrap;
mod management_atu;
pub mod pe_window;
pub mod sfr;
pub mod target;
pub mod write_watch;

pub use backend::{Hold, RngdBackend};
pub use driver::{DeviceBuffer, DmaDirection, DmaTransfer, DriverConfig, RngdSession};
