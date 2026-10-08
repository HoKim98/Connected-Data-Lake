//! Resident model execution through the authored RNGD driver.

pub mod backend;
pub mod claim;
pub mod driver;
pub mod efficiency;
pub mod linear;
mod management_atu;
pub mod pe_bootstrap;
pub mod pe_window;
pub mod resident;
pub mod sfr;
pub mod target;
pub mod wire;
pub mod write_watch;

pub use backend::{Hold, RngdBackend};
pub use driver::{
    DeviceBuffer, DmaDirection, DmaTransfer, DriverConfig, RngdSession,
};
