//! Furiosa architectures: management names, health attributes and PCIe
//! links of Warboy and RNGD.

#[cfg(feature = "std")]
pub mod device;
pub mod rngd;
pub mod warboy;

pub use self::warboy::WarboyConfig;
pub use crate::consts::arch::furiosa::PCI_VENDOR_ID;

/// A Furiosa architecture.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Architecture {
    /// Warboy.
    Warboy,
    /// RNGD.
    Rngd,
}

impl Architecture {
    /// The architecture's name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Warboy => "warboy",
            Self::Rngd => "rngd",
        }
    }

    /// The device class of the management nodes.
    pub const fn management_class(self) -> &'static str {
        match self {
            Self::Warboy => warboy::MANAGEMENT_CLASS,
            Self::Rngd => rngd::MANAGEMENT_CLASS,
        }
    }

    /// The sysfs attribute that answers a card's health.
    pub const fn health_attribute(self) -> &'static str {
        match self {
            Self::Warboy => warboy::HEALTH_ATTRIBUTE,
            Self::Rngd => rngd::HEALTH_ATTRIBUTE,
        }
    }

    /// The PCIe generation and lane count of a card.
    pub const fn pcie_link(self) -> (u8, u8) {
        match self {
            Self::Warboy => (4, 8),
            Self::Rngd => (5, 16),
        }
    }

    /// The management node name of card `index`.
    #[cfg(feature = "std")]
    pub fn management_name(self, index: u8) -> std::string::String {
        match self {
            Self::Warboy => format!("npu{index}_mgmt"),
            Self::Rngd => format!("rngd!npu{index}mgmt"),
        }
    }
}
