//! RNGD direct image and host/device transport contracts.
pub mod image;
pub mod register_file;
pub mod sfr;
pub mod task;
pub mod transport;
pub mod tuc;
pub mod vector;

#[cfg(all(feature = "linux", target_os = "linux", target_endian = "little"))]
pub mod mapping;
pub mod queue;
pub const MANAGEMENT_CLASS: &str = "rngd_mgmt";
pub const HEALTH_ATTRIBUTE: &str = "device_state";
