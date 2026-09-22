//! Exclusive physical-function PLDA DMA register transport.
use core::mem::MaybeUninit;
use std::{fs::File, os::fd::AsRawFd};
use wasm_direct_core::{
    buf::Buf,
    mmap::Mmap,
    sys::bus::{RegisterMap, pci::PciDevice},
};

use super::pcie::{
    self, BridgeVersion, Function, LinkStatus, RegisterWrite, Status, Transfer,
};
use crate::{Error, Result};

/// Bytes of BAR0 the bridge mapping owns, starting at [`pcie::BRIDGE`].
pub const MAPPED_BYTES: usize = 0x4000;

/// Offset of a bridge register inside the mapped window. The window covers
/// the PLDA block alone, so an address below the bridge base, an address at
/// or past the window's last complete word, and a misaligned address each
/// answer with an error value. The separate RNGD MSI-X source block keeps
/// its own mapping.
pub fn window_offset(address: u64) -> Result<usize> {
    address
        .checked_sub(pcie::BRIDGE)
        .and_then(|value| usize::try_from(value).ok())
        .filter(|&value| value % 4 == 0 && value <= MAPPED_BYTES - 4)
        .ok_or(Error::Invalid("PLDA register outside mapped bridge"))
}

/// Where a bridge window lives. Both backings expose the same 16 KiB PLDA
/// block; they differ in who owns the mapping under it.
enum Backing {
    /// A caller-supplied node or device-model file, mapped at the bridge base
    /// so the window starts at offset zero.
    File { map: Mmap, _file: File },
    /// BAR0 of a driverless function, whose PLDA block sits `base` bytes into
    /// the VFIO mapping [`PciDevice`] owns.
    Function { device: PciDevice, base: usize },
}

impl Backing {
    /// Base pointer and byte length of the PLDA block this backing carries.
    fn window(&self) -> (*mut MaybeUninit<u8>, usize) {
        match self {
            Self::File { map, .. } => (map.as_ptr().cast_mut(), map.capacity()),
            // SAFETY: `from_function` established that the BAR0 mapping holds
            // the whole bridge window at this displacement.
            Self::Function { device, base } => (
                unsafe { device.as_ptr().cast_mut().add(*base) },
                MAPPED_BYTES,
            ),
        }
    }
}

/// Owns a BAR0 bridge mapping and a caller-established channel reservation.
/// DMA buffers and descriptor chains remain the caller's pinned resources.
pub struct Bridge {
    backing: Backing,
    channels: u8,
}

impl Bridge {
    /// Map the PF bridge from BAR0, using wasm-direct-core's mmap ownership.
    ///
    /// # Safety
    /// The file must expose RNGD BAR0 at its native offsets, or an equivalent
    /// shared-memory device model. Every selected channel must be exclusively
    /// reserved for this object, including against the kernel driver. Mapping
    /// the file does not itself acquire that reservation. The mapping must
    /// remain accessible until drop; hot removal requires external exclusion.
    /// PCI bus mastering, the DMA address space and MSI/MSI-X routing belong
    /// to the caller's own configuration of the physical function and the
    /// reserved channels, which completes before this call.
    pub unsafe fn map(file: File, channels: u8) -> Result<Self> {
        if channels == 0 {
            return Err(Error::Invalid("empty PLDA channel reservation"));
        }
        let offset = i64::try_from(pcie::BRIDGE)
            .map_err(|_| Error::Invalid("PLDA bridge base exceeds a file offset"))?;
        let map = Mmap::with_capacity(MAPPED_BYTES)
            .exact_capacity()
            .fd(file.as_raw_fd())
            .offset(offset)
            .shared()
            .build()
            .map_err(Error::Mapping)?;
        Ok(Self { backing: Backing::File { map, _file: file }, channels })
    }

    /// Map the PF bridge inside the BAR0 window a driverless function owns.
    /// The function reaches RNGD through vfio-pci, so no vendor node and no
    /// vendor driver takes part in this transport.
    ///
    /// # Safety
    /// The device must carry RNGD BAR0 at its native offsets, so that the
    /// PLDA block stands at [`pcie::BRIDGE`] inside the BAR0 mapping. Every
    /// selected channel must be exclusively reserved for this object. PCI bus
    /// mastering, the DMA address space and MSI/MSI-X routing belong to the
    /// caller's own configuration of the physical function, which completes
    /// before this call. The mapping must remain accessible until drop; hot
    /// removal requires external exclusion.
    pub unsafe fn from_function(
        device: PciDevice,
        channels: u8,
    ) -> Result<Self> {
        if channels == 0 {
            return Err(Error::Invalid("empty PLDA channel reservation"));
        }
        let base = usize::try_from(pcie::BRIDGE)
            .map_err(|_| Error::Invalid("PLDA bridge base exceeds an address"))?;
        let end = base
            .checked_add(MAPPED_BYTES)
            .ok_or(Error::Invalid("PLDA bridge window exceeds an address"))?;
        if Buf::len(&device) < end {
            return Err(Error::Unavailable(
                "BAR0 mapping is smaller than the PLDA bridge window",
            ));
        }
        Ok(Self { backing: Backing::Function { device, base }, channels })
    }

    /// Channel reservation bitmap this mapping owns, one bit per physical
    /// channel in the layout `dma_ch_bitmap` carries.
    pub const fn reservation(&self) -> u8 {
        self.channels
    }

    /// True when the reservation covers this physical channel.
    pub const fn reserved(&self, channel: u8) -> bool {
        channel < pcie::CHANNELS && self.channels & (1 << channel) != 0
    }

    fn channel(&self, channel: u8) -> Result<()> {
        if !self.reserved(channel) {
            return Err(Error::Invalid("PLDA channel is outside the reservation"));
        }
        Ok(())
    }

    fn registers(&self) -> RegisterMap {
        let (base, bytes) = self.backing.window();
        // SAFETY: Self retains the device mapping for each temporary view.
        unsafe { RegisterMap::from_raw_parts(base, bytes) }
    }

    fn offset(address: u64) -> Result<usize> {
        window_offset(address)
    }

    fn read(&self, address: u64) -> Result<u32> {
        let offset = Self::offset(address)?;
        // SAFETY: checked aligned offset inside the retained mapping.
        Ok(unsafe { self.registers().read(offset) })
    }

    fn write(&mut self, register: RegisterWrite) -> Result<()> {
        let offset = Self::offset(register.bar0_offset)?;
        // SAFETY: register plan and reservation establish host write ownership.
        unsafe { self.registers().write(offset, register.value) };
        Ok(())
    }

    /// Read the bridge version word, whose product identity names the PLDA
    /// bridge the mapped window belongs to.
    pub fn identity(&self) -> Result<BridgeVersion> {
        let raw = self.read(Function::Physical.bridge_version())?;
        acquire();
        Ok(BridgeVersion(raw))
    }

    /// Read the PCIe link status word, which reports the negotiated link and
    /// the payload sizes the transport obeys.
    pub fn link(&self) -> Result<LinkStatus> {
        let raw = self.read(Function::Physical.link_status())?;
        acquire();
        Ok(LinkStatus(raw))
    }

    /// Publish an ordered register plan with START last. Returns `false` for
    /// a channel that holds a running transfer; that path performs no
    /// register writes.
    ///
    /// # Safety
    /// Source/destination and any descriptor chain must be valid mapped DMA
    /// addresses for this device and direction, with stable pinned ownership
    /// until completion. CPU cache maintenance for noncoherent mappings must
    /// be complete before this call. The reservation and the buffers outlive
    /// every DMA the channel can perform.
    pub unsafe fn start(&mut self, transfer: Transfer) -> Result<bool> {
        self.channel(transfer.channel)?;
        if transfer.function != Function::Physical {
            return Err(Error::Invalid("PF mapping requires a PF register plan"));
        }
        let writes = transfer.writes()?;
        // Resolve the whole plan before publishing any register write.
        for register in &writes {
            Self::offset(register.bar0_offset)?;
        }
        if self.read(Function::Physical.channel_register(transfer.channel, 0x41c)?)? & 1 != 0 {
            return Ok(false);
        }
        for &register in &writes[..7] {
            self.write(register)?;
        }
        publish();
        self.write(writes[7])?;
        // A read of the same controller drains posted PCIe register writes.
        self.read(writes[7].bar0_offset)?;
        Ok(true)
    }

    /// Return raw channel status; callers distinguish DMA errors from normal
    /// completion and keep buffers owned until the channel has stopped.
    pub fn status(&self, channel: u8) -> Result<Status> {
        self.channel(channel)?;
        let raw = self.read(Function::Physical.channel_register(channel, 0x420)?)?;
        acquire();
        Ok(Status(raw))
    }

    /// True while the channel's START bit stands, which the caller reads as
    /// the controller holding the transfer open.
    pub fn running(&self, channel: u8) -> Result<bool> {
        self.channel(channel)?;
        let control = self.read(Function::Physical.channel_register(channel, 0x41c)?)?;
        acquire();
        Ok(control & 1 != 0)
    }

    /// Request stop by clearing START while preserving the other control bits.
    /// Completion remains a separate observation: buffers and descriptors
    /// stay pinned until the device's stop/completion protocol has finished.
    pub fn request_stop(&mut self, channel: u8) -> Result<()> {
        self.channel(channel)?;
        let address = Function::Physical.channel_register(channel, 0x41c)?;
        let control = self.read(address)?;
        if control & 1 != 0 {
            self.write(RegisterWrite { bar0_offset: address, value: control & !1 })?;
            self.read(address)?;
        }
        Ok(())
    }

    /// Snapshot the controller's processed-length register. The count alone
    /// supplies no completion or interrupt acknowledgement.
    pub fn processed_length(&self, channel: u8) -> Result<u32> {
        self.channel(channel)?;
        self.read(Function::Physical.channel_register(channel, 0x424)?)
    }

    /// Acknowledge only this reserved channel's observed DMA-end/error bits.
    pub fn acknowledge(&mut self, channel: u8) -> Result<u32> {
        self.channel(channel)?;
        let address = Function::Physical.host_interrupt_status();
        let observed = self.read(address)?;
        let write = pcie::acknowledge(Function::Physical, channel, observed)?;
        self.write(write)?;
        self.read(address)?;
        Ok(write.value)
    }
}

fn publish() {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: orders outer-shareable writes before the DMA start register.
    unsafe { core::arch::asm!("dmb oshst", options(nostack, preserves_flags)); }
    #[cfg(not(target_arch = "aarch64"))]
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
}

fn acquire() {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: orders device completion observation before reading DMA output.
    unsafe { core::arch::asm!("dmb oshld", options(nostack, preserves_flags)); }
    #[cfg(not(target_arch = "aarch64"))]
    core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
}
