//! RNGD direct image and host/device transport contracts.
pub mod activation;
pub mod addressing;
pub mod arithmetic;
pub mod benchmark;
pub mod commit;
pub mod control;
#[cfg(feature = "std")]
pub mod compute;
pub mod copy;
#[cfg(all(
    feature = "linux",
    feature = "std",
    target_os = "linux",
    target_arch = "x86_64"
))]
pub mod decoder;
pub mod dot;
pub mod fetch;
pub mod float;
pub mod image;
pub mod instruction;
#[cfg(feature = "polyasm")]
pub mod machine;
pub mod model;
pub mod opcode;
pub mod operand;
pub mod pcie;
pub mod pipeline;
pub mod register_file;
pub mod sfr;
pub mod task;
#[cfg(feature = "std")]
pub mod tensor;
pub mod training;
pub mod transport;
pub mod tuc;
pub mod vector;
pub mod word;

#[cfg(all(feature = "linux", target_os = "linux", target_endian = "little"))]
pub mod mapping;
#[cfg(all(feature = "linux", target_os = "linux", target_endian = "little"))]
pub mod pcie_mapping;
#[cfg(all(feature = "linux", target_os = "linux", target_endian = "little"))]
pub mod virt;
pub mod queue;
#[cfg(all(feature = "linux", target_os = "linux", target_arch = "x86_64"))]
pub mod runtime;
pub const MANAGEMENT_CLASS: &str = "rngd_mgmt";
pub const HEALTH_ATTRIBUTE: &str = "device_state";
