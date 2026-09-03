use core::fmt;

use crate::primitive::{ShortPrimitive, SplitPrimitive};

/// Converts the given bytes to a UTF-8 string.
///
/// # Safety
///
/// The bytes passed in must be valid UTF-8.
#[inline]
const unsafe fn parse_ascii(bytes: &[u8]) -> &str {
    unsafe { str::from_utf8_unchecked(bytes).trim_ascii_end() }
}

/// Converts the given bytes to a primitive value.
///
/// # Safety
///
/// The bytes passed in must be valid.
#[inline]
const unsafe fn parse_primitive<T>(bytes: &[u8]) -> T
where
    T: Copy,
{
    let ptr = bytes.as_ptr().cast();
    unsafe { *ptr }
}

#[expect(
    clippy::upper_case_acronyms,
    reason = "the name is the acronym the specification spells"
)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(usize)]
pub enum NvmeRegister {
    /// Controller Capabilities
    CAP = 0x0000,

    /// Controller Configuration
    CC = 0x0014,

    /// Controller Status
    CSTS = 0x001C,

    /// Admin Queue Attributes
    AQA = 0x0024,

    /// Admin Submission Queue Base Address
    ASQ = 0x0028,

    /// Admin Completion Queue Base Address
    ACQ = 0x0030,
}

/// Answers the byte offset the specification gives each register.
const impl From<NvmeRegister> for usize {
    #[inline]
    fn from(value: NvmeRegister) -> Self {
        value as Self
    }
}

#[expect(
    non_snake_case,
    reason = "the names are the register names the specification \
              spells"
)]
impl NvmeRegister {
    /// Submission Queue y Tail Doorbell
    #[inline]
    pub const fn SQyTDBL(y: u16, dstrd: u16) -> usize {
        0x1000 + ((2 * y.to_usize()) * (4 << dstrd.to_usize()))
    }

    /// Completion Queue y Head Doorbell
    #[inline]
    pub const fn CQyHDBL(y: u16, dstrd: u16) -> usize {
        0x1000 + (((2 * y.to_usize()) + 1) * (4 << dstrd.to_usize()))
    }
}

/// Controller registers located in the MLBAR/MUBAR registers
/// (PCI BAR0 and BAR1) that shall be mapped to a memory space
/// that supports in-order access and variable access widths.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct NvmeCapability(u64);

impl fmt::Debug for NvmeCapability {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NvmeCapability")
            .field("DSTRD", &self.DSTRD())
            .finish()
    }
}

impl fmt::Display for NvmeCapability {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{self:x}")
    }
}

impl fmt::Binary for NvmeCapability {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Octal for NvmeCapability {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::LowerHex for NvmeCapability {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::UpperHex for NvmeCapability {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[expect(
    non_snake_case,
    reason = "the names are the register names the specification \
              spells"
)]
impl NvmeCapability {
    /// Doorbell Stride
    #[inline]
    pub const fn DSTRD(&self) -> u16 {
        (self.0.high_half() & 0b1111).low_half()
    }
}

/// Controller registers located in the MLBAR/MUBAR registers
/// (PCI BAR0 and BAR1) that shall be mapped to a memory space
/// that supports in-order access and variable access widths.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct NvmeControllerStatus(u32);

impl fmt::Debug for NvmeControllerStatus {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NvmeControllerStatus")
            .field("RDY", &self.RDY())
            .field("CFS", &self.CFS())
            .field("SHST", &self.SHST())
            .field("NSSRO", &self.NSSRO())
            .field("PP", &self.PP())
            .field("ST", &self.ST())
            .finish()
    }
}

impl fmt::Display for NvmeControllerStatus {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{self:x}")
    }
}

impl fmt::Binary for NvmeControllerStatus {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Octal for NvmeControllerStatus {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::LowerHex for NvmeControllerStatus {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::UpperHex for NvmeControllerStatus {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum NvmeControllerShutdownStatus {
    NormalOperation = 0b00,
    ShutdownProcessingInProgress = 0b01,
    ShutdownProcessingComplete = 0b10,
    Reserved = 0b11,
}

#[expect(
    non_snake_case,
    reason = "the names are the register names the specification \
              spells"
)]
impl NvmeControllerStatus {
    /// Returns the Ready (RDY).
    #[expect(
        clippy::identity_op,
        reason = "the zero is the offset the specification names, so \
                  folding it away hides which field this is"
    )]
    #[inline]
    pub const fn RDY(&self) -> bool {
        (self.0 >> 0) & 0b1 == 0b1
    }

    /// Returns the Controller Fatal Status (CFS).
    #[inline]
    pub const fn CFS(&self) -> bool {
        (self.0 >> 1) & 0b1 == 0b1
    }

    /// Returns the Shutdown Status (SHST).
    #[inline]
    pub const fn SHST(&self) -> NvmeControllerShutdownStatus {
        match (self.0 >> 2) & 0b11 {
            0b00 => NvmeControllerShutdownStatus::NormalOperation,
            0b01 => NvmeControllerShutdownStatus::ShutdownProcessingInProgress,
            0b10 => NvmeControllerShutdownStatus::ShutdownProcessingComplete,
            0b11 => NvmeControllerShutdownStatus::Reserved,
            _ => unreachable!(),
        }
    }

    /// Returns the NVM Subsystem Reset Occurred (NSSRO).
    #[inline]
    pub const fn NSSRO(&self) -> bool {
        (self.0 >> 4) & 0b1 == 0b1
    }

    /// Returns the Processing Paused (PP).
    #[inline]
    pub const fn PP(&self) -> bool {
        (self.0 >> 5) & 0b1 == 0b1
    }

    /// Returns the Shutdown Type (ST).
    #[inline]
    pub const fn ST(&self) -> bool {
        (self.0 >> 6) & 0b1 == 0b1
    }
}

#[derive(Copy, Clone)]
#[repr(C, align(1))]
pub struct NvmeControllerIdentity([u8; 256]);

impl NvmeControllerIdentity {
    /// Decodes a [`NvmeControllerIdentity`] from given `bytes`.
    #[inline]
    pub const fn from_bytes(bytes: [u8; 256]) -> Self {
        Self(bytes)
    }

    /// Returns the Serial Number (SN).
    #[inline]
    pub const fn serial_number(&self) -> &str {
        unsafe { parse_ascii(&self.0[4..24]) }
    }

    /// Returns the Model Number (MN).
    #[inline]
    pub const fn model_number(&self) -> &str {
        // SAFETY: Valid range
        unsafe { parse_ascii(&self.0[24..64]) }
    }

    /// Returns the Firmware Revision (FR).
    #[inline]
    pub const fn firmware_revision(&self) -> &str {
        // SAFETY: Valid range
        unsafe { parse_ascii(&self.0[64..72]) }
    }

    /// Returns the Maximum Data Transfer Size (MDTS).
    #[inline]
    pub const fn maximum_data_transfer_size(&self) -> u8 {
        self.0[77]
    }
}

impl fmt::Debug for NvmeControllerIdentity {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NvmeIdentity")
            .field("SN", &self.serial_number())
            .field("MN", &self.model_number())
            .field("FR", &self.firmware_revision())
            .field("MDTS", &self.maximum_data_transfer_size())
            .finish()
    }
}

#[derive(Copy, Clone)]
#[repr(transparent)]
pub struct NvmeLBAFormat(u32);

impl NvmeLBAFormat {
    /// Returns the Metadata Size (MS).
    #[inline]
    pub const fn metadata_size(&self) -> u16 {
        self.0.low_half()
    }

    /// Returns the LBA Data Size (LBADS).
    #[inline]
    pub const fn lba_data_size(&self) -> u8 {
        self.0.high_half().low_half()
    }

    /// Returns the Relative Performance (RP).
    #[inline]
    pub const fn relative_performance(&self) -> u8 {
        self.0.high_half().high_half() & 0b00000011
    }
}

impl fmt::Debug for NvmeLBAFormat {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NvmeLBAFormat")
            .field("MS", &self.metadata_size())
            .field("LBADS", &self.lba_data_size())
            .field("RP", &self.relative_performance())
            .finish()
    }
}

#[derive(Copy, Clone)]
#[repr(C, align(8))]
pub struct NvmeNamespaceIdentity([u8; 192]);

impl NvmeNamespaceIdentity {
    /// Decodes a [`NvmeNamespaceIdentity`] from given `bytes`.
    #[inline]
    pub const fn from_bytes(bytes: [u8; 192]) -> Self {
        Self(bytes)
    }

    /// Returns the Namespace Size (NSZE).
    #[inline]
    pub const fn namespace_size(&self) -> u64 {
        // SAFETY: Valid range
        unsafe { parse_primitive(&self.0[0..8]) }
    }

    /// Returns the Namespace Capacity (NCAP).
    #[inline]
    pub const fn namespace_capacity(&self) -> u64 {
        // SAFETY: Valid range
        unsafe { parse_primitive(&self.0[8..16]) }
    }

    /// Returns the Formatted LBA Size (FLBAS).
    #[inline]
    pub const fn formatted_lba_size(&self) -> u8 {
        self.0[26]
    }

    /// Returns the LBA Format x Support (LBAFx).
    #[inline]
    pub const fn lba_format_support_x(&self) -> NvmeLBAFormat {
        let y = self.formatted_lba_size() & 0b111;
        self.lba_format_support_y(y)
    }

    /// Returns the LBA Format y Support (LBAFy).
    ///
    /// `y` should be less than 16.
    #[inline]
    pub const fn lba_format_support_y(&self, y: u8) -> NvmeLBAFormat {
        let offset = 4 * y.to_usize();

        // SAFETY: Valid range
        unsafe { parse_primitive(&self.0[(128 + offset)..(132 + offset)]) }
    }

    /// Returns the unit block size.
    #[inline]
    pub const fn block_size(&self) -> u64 {
        let lba = self.lba_format_support_x();
        1 << lba.lba_data_size()
    }
}

impl fmt::Debug for NvmeNamespaceIdentity {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NvmeNamespace")
            .field("NSZE", &self.namespace_size())
            .field("NCAP", &self.namespace_capacity())
            .field("FLBAS", &self.formatted_lba_size())
            .field("LBAFx", &self.lba_format_support_x())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The one hand-written cast outside `primitive` reads a discriminant,
    /// so the value it answers is the offset the specification spells and
    /// nothing else. Each register is named with its offset here, which is
    /// what turns a changed discriminant into a red test instead of a read
    /// of the wrong doorbell on a live device.
    #[test]
    fn register_offsets_are_the_ones_the_specification_spells() {
        assert_eq!(usize::from(NvmeRegister::CAP), 0x0000);
        assert_eq!(usize::from(NvmeRegister::CC), 0x0014);
        assert_eq!(usize::from(NvmeRegister::CSTS), 0x001C);
        assert_eq!(usize::from(NvmeRegister::AQA), 0x0024);
        assert_eq!(usize::from(NvmeRegister::ASQ), 0x0028);
        assert_eq!(usize::from(NvmeRegister::ACQ), 0x0030);
    }

    /// The specification lays the six registers out in the order they are
    /// declared, so each offset is strictly greater than the one before it.
    /// That ordering is a fact about the layout rather than about the six
    /// literals, so it stays a judge of a reordered or duplicated
    /// discriminant after any future register joins the enum.
    #[test]
    fn register_offsets_ascend_and_never_collide() {
        let offsets = [
            usize::from(NvmeRegister::CAP),
            usize::from(NvmeRegister::CC),
            usize::from(NvmeRegister::CSTS),
            usize::from(NvmeRegister::AQA),
            usize::from(NvmeRegister::ASQ),
            usize::from(NvmeRegister::ACQ),
        ];
        for pair in offsets.windows(2) {
            let [lower, upper] = pair else {
                unreachable!("`windows(2)` yields pairs")
            };
            assert!(lower < upper, "{lower:#06X} must precede {upper:#06X}");
        }
    }
}
