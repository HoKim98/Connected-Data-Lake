//! Furiosa architectures: management names, health attributes and PCIe
//! links of RNGD.

pub(crate) mod rngd;

#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) use crate::consts::arch::furiosa::PCI_VENDOR_ID;

/// A Furiosa architecture.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) enum Architecture {
    /// RNGD.
    Rngd,
}

#[cfg(all(feature = "linux", target_os = "linux"))]
impl Architecture {
    /// The device class of the management nodes.
    #[cfg(all(feature = "linux", target_os = "linux"))]
    pub(crate) const fn management_class(self) -> &'static str {
        match self {
            Self::Rngd => rngd::MANAGEMENT_CLASS,
        }
    }

    /// The sysfs attribute that answers a card's health.
    #[cfg(all(feature = "linux", target_os = "linux"))]
    pub(crate) const fn health_attribute(self) -> &'static str {
        match self {
            Self::Rngd => rngd::HEALTH_ATTRIBUTE,
        }
    }

    /// The PCIe generation and lane count of a card.
    #[cfg(all(feature = "linux", target_os = "linux"))]
    pub(crate) const fn pcie_link(self) -> (u8, u8) {
        match self {
            Self::Rngd => (5, 16),
        }
    }
}
