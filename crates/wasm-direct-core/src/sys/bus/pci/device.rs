extern crate alloc;

use alloc::boxed::Box;
use core::{ffi::c_void, fmt, mem};

use crate::{
    buf::{Buf, BufMut, PagedBytesMut},
    builtins, consts,
    error::ErrorKind,
    fd::{self, AsRawFd},
    fs,
    future::DynFuture,
    mem::PhyAddr,
    mmap,
    primitive::{ShortPrimitive, U64Primitive},
    result::Result,
};

struct PciConfig<FD = fd::CowFd> {
    data: PagedBytesMut,
    fd: FD,
    offset: i64,
}

impl<FD> fmt::Debug for PciConfig<FD>
where
    FD: fmt::Debug,
{
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PciConfig").field("fd", &self.fd).finish()
    }
}

impl PciConfig {
    /// Opens and reads the config data.
    async fn open(addr: super::PciBusAddr) -> Result<Self> {
        // Open the file
        let file = {
            let attr = super::attr::PciDeviceAttr::Config;
            let path = super::discovery::parse_device_path(addr, attr)?;
            let options = fs::FileOptions::default().read_write();
            builtins::fs::open_file_with_statx(&path, options).await?
        };

        // Lock the file (execlusive lock)
        {
            let fd = file.fd.as_raw_fd();
            let operation = consts::LOCK_EX | consts::LOCK_NB;
            builtins::fs::flock(fd, operation).await?
        }

        // SAFETY: Valid file descriptor, offset and capacity
        unsafe {
            let fd = fd::CowFd::from(file.fd);
            let offset = 0;
            let capacity = file.metadata.size;
            Self::new(fd, offset, capacity).await
        }
    }
}

impl<FD> PciConfig<FD> {
    /// Opens and reads the config data.
    ///
    /// # Safety
    ///
    /// - The `fd` should be valid and open.
    /// - The `offset` should be valid.
    /// - The `capacity` should be valid.
    async unsafe fn new(fd: FD, offset: i64, capacity: u64) -> Result<Self>
    where
        FD: fd::AsRawFd,
    {
        // Read the whole data
        let mut data = PagedBytesMut::with_capacity(capacity.to_usize());
        {
            let src = fd.as_raw_fd();
            let src_offset = offset.to_i64();
            let dst = &mut data;
            let count = capacity.to_u64();
            let nonblock = false;
            builtins::pipe::pread(src, src_offset, dst, count, nonblock)
                .await?;
        }
        Ok(Self { data, fd, offset })
    }

    /// Reads the PCI config data.
    #[inline]
    const fn read<const SIZE: usize>(&self, offset: usize) -> &[u8; SIZE] {
        self.data.as_slice()[offset..(offset + SIZE)]
            .as_array()
            .expect("invalid PCI config")
    }

    /// Writes the PCI config data.
    #[inline]
    async fn write<const SIZE: usize>(
        &mut self,
        offset: usize,
        value: [u8; SIZE],
    ) -> Result<()>
    where
        FD: fd::AsRawFd,
    {
        {
            let src = &value;
            let dst = self.fd.as_raw_fd();
            let dst_offset =
                self.offset.strict_add_unsigned(offset.to_u64()).to_i64();
            let count = src.len().to_u64();
            let nonblock = false;
            builtins::pipe::pwrite(src, dst, dst_offset, count, nonblock)
                .await?
        };

        self.data[offset..(offset + SIZE)].copy_from_slice(&value);
        Ok(())
    }
}

macro_rules! pci_config_read {
    [ $(
        const fn $fn:ident(
            &self,
            offset: usize $(,)?
        ) -> $ret:ty;
    )* ] => { impl PciConfig { $(
        #[inline]
        const fn $fn(
            &self,
            offset: usize,
        ) -> $ret {
            const SIZE: usize = size_of::<$ret>();
            let bytes = self.read::<SIZE>(offset);
            <$ret>::from_ne_bytes(*bytes)
        }
    )* } };
}

pci_config_read![
    const fn read_u16(&self, offset: usize) -> u16;
];

macro_rules! pci_config_write {
    [ $(
        async fn $fn:ident(
            &self,
            offset: usize,
            value: $value:ty $(,)?
        ) -> $ret:ty;
    )* ] => { impl PciConfig { $(
        #[inline]
        fn $fn(
            &mut self,
            offset: usize,
            value: $value,
        ) -> impl Future<Output = $ret> {
            const SIZE: usize = size_of::<$value>();
            let value = <$value>::to_ne_bytes(value);
            self.write::<SIZE>(offset, value)
        }
    )* } };
}

pci_config_write![
    async fn write_u16(&self, offset: usize, value: u16) -> Result<()>;
];

#[derive(Debug)]
pub struct PciDevice {
    addr: super::PciBusAddr,
    bar0: mmap::Mmap,
    config: PciConfig,
    driver: super::PciDriver,
    #[cfg(all(feature = "mmap", target_os = "linux"))]
    vfio: Option<super::vfio::VfioDevice>,
}

impl PciDevice {
    /// Opens a PCI device.
    pub async fn open(addr: super::PciBusAddr) -> Result<Self> {
        use super::super::Device;

        // Detect IOMMU Group ID
        let iommu_group_id = {
            let attr = super::attr::PciDeviceAttr::IOMMUGroup;
            let path = super::discovery::parse_device_path(addr, attr)?;
            match builtins::fs::read_link(&path).await {
                Ok(path) => path.file_name().and_then(|name| {
                    usize::from_ascii_bytes(name.as_bytes()).ok()
                }),
                Err(error) if matches!(error.kind(), ErrorKind::NotFound) => {
                    None
                }
                Err(error) => return Err(error),
            }
        };

        // Bind the driver
        let driver_name = match iommu_group_id {
            Some(_) => Some("vfio-pci"),
            None => Some("uio_pci_generic"),
        };
        let r#override = true;

        let mut driver = super::PciDriver::open(addr).await?;
        driver.set(addr, driver_name, r#override).await?;

        // Open a VFIO device fd
        #[cfg(all(feature = "mmap", target_os = "linux"))]
        let vfio = match iommu_group_id {
            Some(group_id) => {
                Some(super::vfio::VfioDevice::open(addr, group_id).await?)
            }
            None => None,
        };

        // Allocate a PCI BAR0 memory space
        let bar0_from_phys = || {
            let attr = super::attr::PciDeviceAttr::Bar0;
            let path = super::discovery::parse_device_path(addr, attr)?;
            mmap::Mmap::open(path).shared().build()
        };
        let bar0 = cfg_select! {
            all(feature = "mmap", target_os = "linux") => match vfio.as_ref() {
                Some(vfio) => {
                    let region = vfio.region(super::vfio::VfioRegionIndex::BAR0)?;
                    let fd = vfio.device_fd();
                    let offset = region.offset().cast_signed();
                    let capacity = region.size().to_usize();
                    mmap::Mmap::with_capacity(capacity)
                        .fd(fd)
                        .offset(offset)
                        .shared()
                        .build()?
                }
                None => bar0_from_phys()?,
            },
            _ => bar0_from_phys()?
        };

        // Allocate a PCI config memory space
        let config = cfg_select! {
            all(feature = "mmap", target_os = "linux") => match vfio.as_ref() {
                Some(vfio) => {
                    let region =
                        vfio.region(super::vfio::VfioRegionIndex::Config)?;
                    // SAFETY: The vfio device fd must be open.
                    let fd = unsafe {
                        let fd: fd::Fd = fd::FromRawFd::from_raw_fd(
                            vfio.device_fd()
                        )?;
                        fd.into()
                    };
                    let offset = i64::from_ne_bytes(
                        region.offset().to_ne_bytes()
                    );
                    let capacity = region.size();
                    // SAFETY: Valid file descriptor, offset and capacity
                    unsafe { PciConfig::new(fd, offset, capacity).await? }
                }
                None => PciConfig::open(addr).await?,
            },
            _ => PciConfig::open(addr).await?,
        };

        let mut device = Self {
            addr,
            bar0,
            config,
            driver,
            #[cfg(all(feature = "mmap", target_os = "linux"))]
            vfio,
        };

        // Configure DMA mode
        device.set_bus_master(true).await?;
        device.set_interrupts(false).await?;

        Ok(device)
    }
}

impl fmt::Display for PciDevice {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        super::super::DeviceInfo::addr(self).fmt(f)
    }
}

const impl Buf for PciDevice {
    type Item = mem::MaybeUninit<u8>;

    #[inline]
    fn as_ptr(&self) -> *const Self::Item {
        self.bar0.as_ptr()
    }

    #[inline]
    fn len(&self) -> usize {
        self.bar0.capacity()
    }
}

const impl BufMut for PciDevice {
    #[inline]
    fn as_mut_ptr(&mut self) -> *mut Self::Item {
        self.bar0.as_mut_ptr()
    }
}

const impl super::super::DeviceInfo for PciDevice {
    #[inline]
    fn addr(&self) -> super::super::BusAddr {
        super::super::BusAddr::Pci(self.addr)
    }

    #[inline]
    fn class(&self) -> u16 {
        let offset = 10; // Subclass, Class code
        self.config.read_u16(offset)
    }

    #[inline]
    fn device(&self) -> u16 {
        let offset = 2; // Device ID
        self.config.read_u16(offset)
    }

    #[inline]
    fn vendor(&self) -> u16 {
        let offset = 0; // Vendor ID
        self.config.read_u16(offset)
    }
}

impl PciDevice {
    /// Configures the PCI command register.
    #[inline]
    fn set_command(
        &mut self,
        reg: u8,
        value: bool,
    ) -> impl Future<Output = Result<()>> {
        let offset = 4; // Command
        let mask = !(1 << reg);
        let patch = u16::from(value) << reg;
        let value = self.config.read_u16(offset) & mask | patch;
        self.config.write_u16(offset, value)
    }
}

impl super::super::Device for PciDevice {
    fn attach_dma_buffer_unchecked(
        &mut self,
        vaddr: *mut c_void,
        len: usize,
        addr: &mut PhyAddr,
    ) -> Result<()> {
        cfg_select! {
            all(feature = "mmap", target_os = "linux") => {
                match self.vfio.as_mut() {
                    Some(vfio) => vfio.attach_dma_buffer(vaddr, len, addr),
                    None => Ok(()),
                }
            },
            _ => {
                let _ = (vaddr, len, addr); // no-op; direct access
                Ok(())
            },
        }
    }

    #[inline]
    fn set_bus_master(&mut self, enable: bool) -> DynFuture<'_, Result<()>> {
        let reg = 2; // Bus Master
        let value = enable;
        Box::pin(self.set_command(reg, value))
    }

    #[inline]
    fn set_driver<'a>(
        &'a mut self,
        name: Option<&'a str>,
        r#override: bool,
    ) -> DynFuture<'a, Result<()>> {
        let addr = self.addr;
        Box::pin(self.driver.set(addr, name, r#override))
    }

    #[inline]
    fn set_interrupts(&mut self, enable: bool) -> DynFuture<'_, Result<()>> {
        let reg = 10; // Interrupt Disable
        let value = !enable;
        Box::pin(self.set_command(reg, value))
    }

    #[inline]
    fn set_io_space_access(
        &mut self,
        enable: bool,
    ) -> DynFuture<'_, Result<()>> {
        let reg = 0; // I/O Space
        let value = enable;
        Box::pin(self.set_command(reg, value))
    }

    #[inline]
    fn set_memory_space_access(
        &mut self,
        enable: bool,
    ) -> DynFuture<'_, Result<()>> {
        let reg = 1; // Memory Space
        let value = enable;
        Box::pin(self.set_command(reg, value))
    }

    #[inline]
    fn set_parity_error_response(
        &mut self,
        enable: bool,
    ) -> DynFuture<'_, Result<()>> {
        let reg = 6; // Parity Error Response
        let value = enable;
        Box::pin(self.set_command(reg, value))
    }

    #[inline]
    fn set_serr(&mut self, enable: bool) -> DynFuture<'_, Result<()>> {
        let reg = 8; // SERR Enable
        let value = enable;
        Box::pin(self.set_command(reg, value))
    }
}
