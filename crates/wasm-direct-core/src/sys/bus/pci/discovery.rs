#[cfg(target_os = "linux")]
pub fn parse_device_path(
    addr: super::PciBusAddr,
    attr: super::attr::PciDeviceAttr,
) -> crate::result::Result<crate::path::PathBuf> {
    extern crate alloc;
    alloc::format!("/sys/bus/pci/devices/{addr}/{attr}").try_into()
}

#[cfg(target_os = "linux")]
pub fn parse_driver_path(
    name: &str,
    attr: super::attr::PciDriverAttr,
) -> crate::result::Result<crate::path::PathBuf> {
    extern crate alloc;
    alloc::format!("/sys/bus/pci/drivers/{name}/{attr}").try_into()
}
