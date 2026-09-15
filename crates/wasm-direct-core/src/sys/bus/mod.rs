#[cfg(feature = "pci")]
pub mod pci;

use core::{ffi::c_void, fmt, mem, ptr};

use crate::{
    buf::{Buf, BufMut, DMABuf},
    future::DynFuture,
    mem::PhyAddr,
    primitive::ShortPrimitive,
    result::Result,
};

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BusAddr {
    #[cfg(feature = "pci")]
    Pci(self::pci::PciBusAddr),
}

impl fmt::Display for BusAddr {
    #[inline]
    fn fmt(
        &self,
        #[cfg_attr(
            not(feature = "pci"),
            expect(
                unused_variables,
                reason = "the only bus this writes is gated to `pci`, so a \
                          build that names no bus writes nothing"
            )
        )]
        f: &mut fmt::Formatter<'_>,
    ) -> fmt::Result {
        match *self {
            #[cfg(feature = "pci")]
            Self::Pci(addr) => write!(f, "PCI[{addr}]"),
        }
    }
}

/// A device register map.
#[derive(Copy, Clone, Debug)]
pub struct RegisterMap {
    phy: *mut mem::MaybeUninit<u8>,
    len: usize,
}

impl RegisterMap {
    /// Views registers in an existing device mapping without taking ownership.
    ///
    /// # Safety
    /// `base` must describe a live device mapping of `len` bytes. The owner
    /// must retain that mapping while this map or any copy is used. Each
    /// access must satisfy the register's alignment, width and device rules.
    #[inline]
    pub const unsafe fn from_raw_parts(
        base: *mut mem::MaybeUninit<u8>,
        len: usize,
    ) -> Self {
        Self { phy: base, len }
    }

    /// Reads a register from the map.
    ///
    /// # Safety
    ///
    /// The device should be managed.
    /// The register should be in the map.
    #[inline]
    pub unsafe fn read<R, T>(&self, reg: R) -> T
    where
        R: Into<usize>,
    {
        let reg = reg.into();
        unsafe { self.read_inner(reg) }
    }

    #[inline]
    unsafe fn read_inner<T>(&self, reg: usize) -> T {
        debug_assert!(
            reg.strict_add(size_of::<T>()) <= self.len,
            "out of memory while reading a register",
        );

        // SAFETY: Valid register
        let src = unsafe {
            let ptr = self.phy.cast_const();
            ptr.byte_add(reg).cast()
        };

        // SAFETY: Valid pointer
        unsafe { ptr::read_volatile(src) }
    }

    /// Writes a register from the map.
    ///
    /// # Safety
    ///
    /// The device should be managed.
    /// The register should be in the map.
    #[inline]
    pub unsafe fn write<R, T>(&self, reg: R, value: T)
    where
        R: Into<usize>,
    {
        let reg = reg.into();
        unsafe { self.write_inner(reg, value) }
    }

    #[inline]
    unsafe fn write_inner<T>(&self, reg: usize, value: T) {
        debug_assert!(
            reg.strict_add(size_of::<T>()) <= self.len,
            "out of memory while writing a register",
        );

        // SAFETY: Valid register
        let dst = unsafe {
            let ptr = self.phy;
            ptr.byte_add(reg).cast()
        };

        // SAFETY: Valid pointer
        unsafe { ptr::write_volatile(dst, value) }
    }
}

pub const trait DeviceInfo:
    [const] BufMut<Item = mem::MaybeUninit<u8>>
{
    /// Returns the bus address.
    fn addr(&self) -> BusAddr;

    /// Returns the device class ID.
    fn class(&self) -> u16;

    /// Returns the device ID.
    fn device(&self) -> u16;

    /// Returns the register map.
    #[inline]
    fn register_map(&self) -> RegisterMap {
        RegisterMap {
            phy: self.as_ptr().cast_mut(),
            len: self.len(),
        }
    }

    /// Returns the vendor ID.
    fn vendor(&self) -> u16;
}

pub trait Device: DeviceInfo {
    /// Attaches a DMA buffer into the device.
    fn attach_dma_buffer_unchecked(
        &mut self,
        vaddr: *mut c_void,
        len: usize,
        addr: &mut PhyAddr,
    ) -> Result<()>;

    /// If set the device can behave as a `bus master`.
    fn set_bus_master(&mut self, enable: bool) -> DynFuture<'_, Result<()>>;

    /// If set the device is bound to the target driver.
    fn set_driver<'a>(
        &'a mut self,
        name: Option<&'a str>,
        r#override: bool,
    ) -> DynFuture<'a, Result<()>>;

    /// If set the assertion of the device's `INTx` signal is disabled.
    fn set_interrupts(&mut self, enable: bool) -> DynFuture<'_, Result<()>>;

    /// If set the device respond to `I/O Space` accesses.
    fn set_io_space_access(
        &mut self,
        enable: bool,
    ) -> DynFuture<'_, Result<()>>;

    /// If set the device can respond to `Memory Space` accesses.
    fn set_memory_space_access(
        &mut self,
        enable: bool,
    ) -> DynFuture<'_, Result<()>>;

    /// If set the device will take its normal action when a parity error is
    /// detected.
    fn set_parity_error_response(
        &mut self,
        enable: bool,
    ) -> DynFuture<'_, Result<()>>;

    /// If set the `SERR` driver is enabled.
    fn set_serr(&mut self, enable: bool) -> DynFuture<'_, Result<()>>;
}

pub trait DeviceExt: Device {
    /// Attaches a DMA buffer into the device.
    ///
    /// # Panics
    ///
    /// Panics if the total capacity is bigger than `usize::MAX`.
    #[inline]
    fn attach_dma_buffer<'a, T, B, U>(
        &mut self,
        mut buf: DMABuf<'a, T, B, U>,
    ) -> Result<DMABuf<'a, T, B, U>>
    where
        B: Buf<Item = mem::MaybeUninit<T>>,
        T: Copy,
        U: ShortPrimitive,
    {
        let vaddr = buf.as_mut_ptr().cast();
        let len = buf.len().strict_mul(size_of::<T>());
        let addr = buf.phy_addr_mut();
        self.attach_dma_buffer_unchecked(vaddr, len, addr)?;
        Ok(buf)
    }
}

impl<T> DeviceExt for T where T: Device {}
