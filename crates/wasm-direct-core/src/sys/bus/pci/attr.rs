use core::fmt;

#[derive(Copy, Clone, Debug)]
pub enum PciDeviceAttr {
    Bar0,
    Config,
    Driver,
    DriverOverride,
    #[cfg(target_os = "linux")]
    IOMMUGroup,
}

impl PciDeviceAttr {
    #[inline]
    pub const fn as_str(&self) -> &str {
        match self {
            Self::Bar0 => "resource0",
            Self::Config => "config",
            Self::Driver => "driver",
            Self::DriverOverride => "driver_override",
            #[cfg(target_os = "linux")]
            Self::IOMMUGroup => "iommu_group",
        }
    }
}

impl fmt::Display for PciDeviceAttr {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_str().fmt(f)
    }
}

#[derive(Copy, Clone, Debug)]
pub enum PciDriverAttr {
    Bind,
    Unbind,
}

impl PciDriverAttr {
    #[inline]
    pub const fn as_str(&self) -> &str {
        match self {
            Self::Bind => "bind",
            Self::Unbind => "unbind",
        }
    }
}

impl fmt::Display for PciDriverAttr {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_str().fmt(f)
    }
}
