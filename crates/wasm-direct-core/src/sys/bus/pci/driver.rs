extern crate alloc;

use alloc::string::{String, ToString};

use crate::{
    builtins, fd::AsRawFd, fs, primitive::U64Primitive, result::Result,
};

#[derive(Debug)]
pub struct PciDriver {
    name: Option<String>,
}

impl PciDriver {
    /// Opens and reads the driver data.
    #[cfg(target_os = "linux")]
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display),
    ))]
    pub async fn open(addr: super::PciBusAddr) -> Result<Self> {
        // Read the link
        let name = {
            use crate::error::ErrorKind;

            let attr = super::attr::PciDeviceAttr::Driver;
            let path = super::discovery::parse_device_path(addr, attr)?;
            match builtins::fs::read_link(&path).await {
                Ok(path) => path.file_name().map(|name| name.into()),
                Err(error) if matches!(error.kind(), ErrorKind::NotFound) => {
                    None
                }
                Err(error) => return Err(error),
            }
        };

        Ok(Self { name })
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    async fn bind(
        &mut self,
        addr: super::PciBusAddr,
        name: &str,
        r#override: bool,
    ) -> Result<()> {
        debug_assert_eq!(self.name.as_deref(), None);

        if r#override {
            let attr = super::attr::PciDeviceAttr::DriverOverride;
            let path = super::discovery::parse_device_path(addr, attr)?;
            let options = fs::FileOptions::default().write_only();
            let fd = builtins::fs::open_file(&path, options).await?;

            let src = name.as_bytes();
            let dst = fd.as_raw_fd();
            let dst_offset = 0;
            let count = src.len().to_u64();
            let nonblock = false;
            builtins::pipe::pwrite(src, dst, dst_offset, count, nonblock)
                .await?;
        }

        let attr = super::attr::PciDriverAttr::Bind;
        let path = super::discovery::parse_driver_path(name, attr)?;
        let options = fs::FileOptions::default().write_only();
        let file = builtins::fs::open_file(&path, options).await?;
        let addr = addr.to_string().into_bytes();

        let src = addr.as_slice();
        let dst = file.as_raw_fd();
        let dst_offset = 0;
        let count = src.len().to_u64();
        let nonblock = false;
        builtins::pipe::pwrite(src, dst, dst_offset, count, nonblock).await?;

        self.name = Some(name.into());
        Ok(())
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    async fn unbind(
        &mut self,
        addr: super::PciBusAddr,
        name: String,
    ) -> Result<()> {
        debug_assert_eq!(self.name.as_ref(), Some(&name));

        let attr = super::attr::PciDriverAttr::Unbind;
        let path = super::discovery::parse_driver_path(&name, attr)?;
        let options = fs::FileOptions::default().write_only();
        let file = builtins::fs::open_file(&path, options).await?;
        let addr = addr.to_string().into_bytes();

        let src = addr.as_slice();
        let dst = file.as_raw_fd();
        let dst_offset = 0;
        let count = src.len().to_u64();
        let nonblock = false;
        builtins::pipe::pwrite(src, dst, dst_offset, count, nonblock).await?;

        self.name = None;
        Ok(())
    }

    pub async fn set(
        &mut self,
        addr: super::PciBusAddr,
        name: Option<&str>,
        r#override: bool,
    ) -> Result<()> {
        match (&self.name, name) {
            // Keep unbound
            (None, None) => Ok(()),
            // Bind
            (None, Some(name)) => self.bind(addr, name, r#override).await,
            // Unbind
            (Some(old), None) => self.unbind(addr, old.clone()).await,
            // Same driver
            (Some(old), Some(new)) if old == new => Ok(()),
            // Update
            (Some(old), Some(new)) => {
                self.unbind(addr, old.clone()).await?;
                self.bind(addr, new, r#override).await
            }
        }
    }
}
