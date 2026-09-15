//! Architecture-specific contracts, pinned sources in the crate README.

pub mod rngd;
pub mod warboy;
pub use warboy::WarboyConfig;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Architecture {
    Warboy,
    Rngd,
}

impl Architecture {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Warboy => "warboy",
            Self::Rngd => "rngd",
        }
    }

    pub const fn management_class(self) -> &'static str {
        match self {
            Self::Warboy => warboy::MANAGEMENT_CLASS,
            Self::Rngd => rngd::MANAGEMENT_CLASS,
        }
    }

    pub const fn health_attribute(self) -> &'static str {
        match self {
            Self::Warboy => warboy::HEALTH_ATTRIBUTE,
            Self::Rngd => rngd::HEALTH_ATTRIBUTE,
        }
    }

    pub const fn pcie_link(self) -> (u8, u8) {
        match self {
            Self::Warboy => (4, 8),
            Self::Rngd => (5, 16),
        }
    }

    #[cfg(feature = "std")]
    pub fn management_name(self, index: u8) -> std::string::String {
        match self {
            Self::Warboy => format!("npu{index}_mgmt"),
            Self::Rngd => format!("rngd!npu{index}mgmt"),
        }
    }
}

/// Vendor ID published in Furiosa device discovery contracts.
pub const PCI_VENDOR_ID: u16 = 0x1ed2;
#[cfg(feature = "std")]
pub mod device;
