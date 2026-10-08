//! Warboy B0: independent PE0/PE1 or a fused two-PE device.

pub use crate::consts::arch::furiosa::warboy::{
    HEALTH_ATTRIBUTE, MANAGEMENT_CLASS,
};

/// The PE configuration of one Warboy device.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WarboyConfig {
    /// PE0 alone.
    Pe0,
    /// PE1 alone.
    Pe1,
    /// PE0 and PE1 fused into one device.
    Fused,
}

impl WarboyConfig {
    /// The PE mask of the configuration.
    pub const fn pe_mask(self) -> u8 {
        match self {
            Self::Pe0 => 1,
            Self::Pe1 => 2,
            Self::Fused => 3,
        }
    }

    /// The device node name of the configuration on card `index`.
    #[cfg(feature = "std")]
    pub(crate) fn device_name(self, index: u8) -> std::string::String {
        match self {
            Self::Pe0 => format!("npu{index}pe0"),
            Self::Pe1 => format!("npu{index}pe1"),
            Self::Fused => format!("npu{index}pe0-1"),
        }
    }
}
