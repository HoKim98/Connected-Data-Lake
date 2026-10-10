//! Resident model execution through the authored RNGD driver.

pub(crate) mod backend;
pub(crate) mod claim;
pub(crate) mod driver;
pub(crate) mod efficiency;
pub(crate) mod linear;
mod management_atu;
pub(crate) mod pe_bootstrap;
pub(crate) mod pe_window;
pub(crate) mod resident;
pub(crate) mod sfr;
pub(crate) mod target;
pub(crate) mod wire;
pub(crate) mod write_watch;

pub(crate) use backend::{Hold, RngdBackend};
pub(crate) use driver::{
    DeviceBuffer, DmaDirection, DmaTransfer, DriverConfig, RngdSession,
};
