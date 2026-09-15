//! Warboy B0: independent PE0/PE1 or a fused two-PE device.

pub const MANAGEMENT_CLASS: &str = "npu_mgmt";
pub const HEALTH_ATTRIBUTE: &str = "alive";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WarboyConfig {
    Pe0,
    Pe1,
    Fused,
}

impl WarboyConfig {
    pub const fn pe_mask(self) -> u8 {
        match self {
            Self::Pe0 => 1,
            Self::Pe1 => 2,
            Self::Fused => 3,
        }
    }

    #[cfg(feature = "std")]
    pub fn device_name(self, index: u8) -> std::string::String {
        match self {
            Self::Pe0 => format!("npu{index}pe0"),
            Self::Pe1 => format!("npu{index}pe1"),
            Self::Fused => format!("npu{index}pe0-1"),
        }
    }
}
