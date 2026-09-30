//! Resident model execution through the authored RNGD driver.

pub mod driver;
pub mod edf;
pub mod resident;
pub mod wire;
pub mod pe_bootstrap;
mod management_atu;
pub mod sfr;

pub use driver::{DeviceBuffer, DmaDirection, DmaTransfer, DriverConfig, RngdSession};
