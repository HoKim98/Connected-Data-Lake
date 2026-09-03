extern crate alloc;

use alloc::format;
use core::{ffi::c_void, fmt, ptr};

use bitflags::bitflags;

use crate::{
    builtins,
    edma::blocking,
    error::bail,
    fd::{self, AsRawFd},
    fs,
    mem::PhyAddr,
    path::PathBuf,
    primitive::{Primitive, ShortPrimitive, U64Primitive},
    result::Result,
};

const VFIO_TYPE: u32 = u32::from(b';');
const VFIO_BASE: u32 = 100;

const VFIO_API_VERSION: i32 = 0;
const VFIO_TYPE1_IOMMU: i32 = 1;

#[expect(
    clippy::identity_op,
    reason = "the zero is the ordinal the specification names, so \
              folding it away hides which request this is"
)]
const VFIO_GET_API_VERSION: blocking::ioctl::Ioctl =
    ::libc::_IO(VFIO_TYPE, VFIO_BASE + 0);
const VFIO_CHECK_EXTENSION: blocking::ioctl::Ioctl =
    ::libc::_IO(VFIO_TYPE, VFIO_BASE + 1);
const VFIO_SET_IOMMU: blocking::ioctl::Ioctl =
    ::libc::_IO(VFIO_TYPE, VFIO_BASE + 2);
const VFIO_GROUP_GET_STATUS: blocking::ioctl::Ioctl =
    ::libc::_IO(VFIO_TYPE, VFIO_BASE + 3);
const VFIO_GROUP_SET_CONTAINER: blocking::ioctl::Ioctl =
    ::libc::_IO(VFIO_TYPE, VFIO_BASE + 4);
// const VFIO_GROUP_UNSET_CONTAINER: blocking::ioctl::Ioctl =
//     ::libc::_IO(VFIO_TYPE, VFIO_BASE + 5);
const VFIO_GROUP_GET_DEVICE_FD: blocking::ioctl::Ioctl =
    ::libc::_IO(VFIO_TYPE, VFIO_BASE + 6);
const VFIO_DEVICE_GET_REGION_INFO: blocking::ioctl::Ioctl =
    ::libc::_IO(VFIO_TYPE, VFIO_BASE + 8);
// const VFIO_DEVICE_RESET: blocking::ioctl::Ioctl =
//     ::libc::_IO(VFIO_TYPE, VFIO_BASE + 11);
// const VFIO_IOMMU_GET_INFO: blocking::ioctl::Ioctl = ::libc::_IO(VFIO_TYPE,
// VFIO_BASE + 12);
const VFIO_IOMMU_MAP_DMA: blocking::ioctl::Ioctl =
    ::libc::_IO(VFIO_TYPE, VFIO_BASE + 13);

bitflags! {
    #[derive(Debug)]
    #[repr(C)]
    struct VFIOGroupFlags: u32 {
        const Viable = 1 << 0;
        const ContainerSet = 1 << 1;
    }

    #[derive(Debug)]
    #[repr(C)]
    struct VfioRegionFlags: u32 {
        const Read = 1 << 0;
        const Write = 1 << 1;
        const Mmap = 1 << 2;
    }

    #[derive(Debug)]
    #[repr(C)]
    struct VfioIommuType1DmaFlags: u32 {
        const Read = 1 << 0;
        const Write = 1 << 1;
        const VAddr = 1 << 2;
    }
}

#[derive(Debug)]
#[repr(C)]
struct VfioGroupStatus {
    argsz: u32,
    flags: VFIOGroupFlags,
}

const impl Default for VfioGroupStatus {
    #[inline]
    fn default() -> Self {
        Self {
            // SAFETY: A VFIO argument struct is a handful of words, so its
            // size is a value the `u32` the ABI declares names whole.
            argsz: unsafe { size_of::<Self>().to_u32_unchecked() },
            flags: VFIOGroupFlags::empty(),
        }
    }
}

#[expect(
    clippy::upper_case_acronyms,
    reason = "the name is the acronym the specification spells"
)]
#[derive(Debug)]
#[repr(u32)]
pub enum VfioRegionIndex {
    BAR0 = 0,
    BAR1,
    BAR2,
    BAR3,
    BAR4,
    BAR5,
    ROM,
    Config,
    Vga,
    NumRegions,
}

#[repr(C)]
pub(super) struct VfioRegionInfo {
    argsz: u32,
    flags: VfioRegionFlags,
    index: VfioRegionIndex,
    resv: u32,
    size: u64,
    offset: u64,
}

impl fmt::Debug for VfioRegionInfo {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VfioRegionInfo")
            .field("flags", &self.flags)
            .field("index", &self.index)
            .field("size", &self.size)
            .field("offset", &self.offset)
            .finish()
    }
}

impl VfioRegionInfo {
    #[inline]
    const fn new(index: VfioRegionIndex) -> Self {
        Self {
            // SAFETY: A VFIO argument struct is a handful of words, so its
            // size is a value the `u32` the ABI declares names whole.
            argsz: unsafe { size_of::<Self>().to_u32_unchecked() },
            flags: VfioRegionFlags::empty(),
            index,
            resv: 0,
            size: 0,
            offset: 0,
        }
    }

    #[inline]
    pub(super) const fn offset(&self) -> u64 {
        self.offset
    }

    #[inline]
    pub(super) const fn size(&self) -> u64 {
        self.size
    }
}

#[derive(Debug)]
#[repr(C)]
struct VfioIommuType1DmaMap {
    argsz: u32,
    flags: VfioIommuType1DmaFlags,
    vaddr: u64,
    iova: u64,
    size: u64,
}

impl VfioIommuType1DmaMap {
    #[inline]
    fn new(vaddr: *mut c_void, iova: u64, len: usize) -> Self {
        Self {
            // SAFETY: A VFIO argument struct is a handful of words, so its
            // size is a value the `u32` the ABI declares names whole.
            argsz: unsafe { size_of::<Self>().to_u32_unchecked() },
            flags: VfioIommuType1DmaFlags::Read | VfioIommuType1DmaFlags::Write,
            vaddr: vaddr.expose_provenance().to_u64(),
            iova,
            size: len.to_u64(),
        }
    }
}

#[derive(Debug)]
pub(super) struct VfioDevice {
    // NOTE: ordered
    device: fd::OwnedFd,
    #[expect(
        dead_code,
        reason = "the descriptor is held open for its `Drop`, which \
                  keeps the group bound to the container, and no code \
                  reads it"
    )]
    group: fd::OwnedFd,
    container: fd::OwnedFd,

    iova: usize,
}

impl VfioDevice {
    pub(super) async fn open(
        addr: super::PciBusAddr,
        group_id: usize,
    ) -> Result<Self> {
        // Open a VFIO container file
        let container = {
            let options = fs::FileOptions::default().read_write();
            let path: PathBuf = "/dev/vfio/vfio".try_into()?;
            builtins::fs::open_file(&path, options).await?
        };

        // Validate the VFIO container
        // SAFETY: Valid request
        unsafe {
            let fd = container.as_raw_fd();
            let request = VFIO_GET_API_VERSION;
            let args = ();
            let ret = blocking::ioctl::ioctl(fd, request, args)?;
            if ret != VFIO_API_VERSION {
                bail!(Unsupported, "Unknown VFIO API version")
            }
        }
        unsafe {
            let fd = container.as_raw_fd();
            let request = VFIO_CHECK_EXTENSION;
            let args = VFIO_TYPE1_IOMMU;
            let ret = blocking::ioctl::ioctl_unchecked(fd, request, args);
            if ret != 1 {
                bail!(Unsupported, "VFIO Type 1 IOMMU driver is not supported")
            }
        }

        // Open a VFIO group file
        let group = {
            let options = fs::FileOptions::default().read_write();
            let path: PathBuf = format!("/dev/vfio/{group_id}").try_into()?;
            builtins::fs::open_file(&path, options).await?
        };

        // Validate the VFIO group
        // SAFETY: Valid request
        unsafe {
            let mut status = VfioGroupStatus::default();

            let fd = group.as_raw_fd();
            let request = VFIO_GROUP_GET_STATUS;
            let args = &raw mut status;
            blocking::ioctl::ioctl_ok(fd, request, args)?;

            if !status.flags.contains(VFIOGroupFlags::Viable) {
                bail!(
                    Unsupported,
                    "Group is not viable (ensure all devices in group are bound to `vfio-pci`)"
                )
            }
        }

        // Attach the group into the VFIO container
        // SAFETY: Valid request
        unsafe {
            let fd = group.as_raw_fd();
            let request = VFIO_GROUP_SET_CONTAINER;
            let args = &container.as_raw_fd();
            blocking::ioctl::ioctl_ok(fd, request, args)?
        }

        // Enable the target IOMMU model
        // SAFETY: Valid request
        unsafe {
            let fd = container.as_raw_fd();
            let request = VFIO_SET_IOMMU;
            let args = VFIO_TYPE1_IOMMU;
            blocking::ioctl::ioctl_ok(fd, request, args)?
        }

        // Get a file descriptor for the device
        let device = unsafe {
            let addr = addr.to_os_string();

            let fd = group.as_raw_fd();
            let request = VFIO_GROUP_GET_DEVICE_FD;
            let args = addr.as_ptr();
            let fd = blocking::ioctl::ioctl(fd, request, args)?;

            drop(addr);
            fd::FromRawFd::from_raw_fd(fd)?
        };

        #[inline]
        fn default_iova() -> usize {
            cfg_select! {
                feature = "rand" => {
                    use rand::rand_core::Rng;
                    let mut rng = ::rand::rng();
                    0x100000 + Rng::next_u64(&mut rng).to_usize()
                },
                _ => 0x1000,
            }
        }

        Ok(Self {
            device,
            group,
            container,
            iova: default_iova(),
        })
    }

    /// Attaches the DMA buffer into the VFIO container.
    #[inline]
    pub(super) fn attach_dma_buffer(
        &mut self,
        vaddr: *mut c_void,
        len: usize,
        addr: &mut PhyAddr,
    ) -> Result<()> {
        // Get the proper IOVA
        let iova = self.iova.to_u64();

        let map = VfioIommuType1DmaMap::new(vaddr, iova, len);

        // SAFETY: Valid request
        unsafe {
            let fd = self.container.as_raw_fd();
            let request = VFIO_IOMMU_MAP_DMA;
            let args = &map;
            blocking::ioctl::ioctl_ok(fd, request, args)?
        }

        // Update the IOVA
        // SAFETY: Valid IOVA
        self.iova = self.iova.strict_add(len);
        unsafe {
            addr.set(ptr::with_exposed_provenance_mut(iova.to_usize()))
        };
        Ok(())
    }

    /// Returns the device [fd::RawFd].
    #[inline]
    pub(super) fn device_fd(&self) -> fd::RawFd {
        self.device.as_raw_fd()
    }

    /// Gets the PCI region info.
    #[inline]
    pub(super) fn region(
        &self,
        index: VfioRegionIndex,
    ) -> Result<VfioRegionInfo> {
        let mut region = VfioRegionInfo::new(index);

        unsafe {
            let fd = self.device.as_raw_fd();
            let request = VFIO_DEVICE_GET_REGION_INFO;
            let args = &raw mut region;
            blocking::ioctl::ioctl_ok(fd, request, args)?
        };

        Ok(region)
    }
}
