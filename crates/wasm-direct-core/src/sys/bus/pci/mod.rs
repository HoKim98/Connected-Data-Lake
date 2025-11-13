mod addr;
mod attr;
pub mod discovery;
#[cfg(all(feature = "mmap", target_os = "linux"))]
pub(crate) mod vfio;

pub use self::{
    addr::PciBusAddr,
    attr::{PciDeviceAttr, PciDriverAttr},
};

cfg_select! {
    feature = "builtins-fs" => {
        mod driver;
        pub use self::driver::PciDriver;
    },
    _ => {},
}

cfg_select! {
    feature = "mmap" => {
        mod device;
        pub use self::device::PciDevice;
    },
    _ => {},
}
