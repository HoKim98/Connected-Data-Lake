//! PCI configuration space: the capability lists a function's `config`
//! attribute carries.
//!
//! The standard list starts at the pointer in byte 0x34 and the extended list
//! at byte 0x100. A reader that lacks `CAP_SYS_ADMIN` gets the first 64
//! bytes, so the extended capabilities (ACS, DPC, AER, DSN, DVSEC) appear when
//! the walk runs with that capability and stay `None` otherwise.

use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

/// Standard capability id of the PCI Express capability.
const CAP_PCIE: u8 = 0x10;
/// Extended capability ids.
const EXT_AER: u16 = 0x0001;
const EXT_DSN: u16 = 0x0003;
const EXT_ACS: u16 = 0x000d;
const EXT_SRIOV: u16 = 0x0010;
const EXT_DPC: u16 = 0x001d;
const EXT_DVSEC: u16 = 0x0023;
/// The DVSEC vendor id the CXL specification assigns.
const DVSEC_VENDOR_CXL: u16 = 0x1e98;

/// The role a PCI Express capability reports for its function.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PortType {
    Endpoint,
    LegacyEndpoint,
    RootPort,
    SwitchUpstream,
    SwitchDownstream,
    PcieToPciBridge,
    PciToPcieBridge,
    RootComplexEndpoint,
    RootComplexEventCollector,
    Reserved(u8),
}

impl PortType {
    fn from_bits(bits: u8) -> Self {
        match bits {
            0x0 => Self::Endpoint,
            0x1 => Self::LegacyEndpoint,
            0x4 => Self::RootPort,
            0x5 => Self::SwitchUpstream,
            0x6 => Self::SwitchDownstream,
            0x7 => Self::PcieToPciBridge,
            0x8 => Self::PciToPcieBridge,
            0x9 => Self::RootComplexEndpoint,
            0xa => Self::RootComplexEventCollector,
            other => Self::Reserved(other),
        }
    }

    /// Answers whether the function forwards traffic for functions below it.
    pub const fn is_port(&self) -> bool {
        matches!(
            self,
            Self::RootPort
                | Self::SwitchUpstream
                | Self::SwitchDownstream
                | Self::PcieToPciBridge
                | Self::PciToPcieBridge
        )
    }
}

/// The PCI Express capability.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pcie {
    /// Offset of the capability in configuration space.
    pub offset: u16,
    pub port_type: PortType,
    pub version: u8,
    pub slot: bool,
    /// Largest payload the function supports, in bytes.
    pub mps_supported: u32,
    /// Payload size programmed in Device Control, in bytes.
    pub mps: u32,
    /// Read request size programmed in Device Control, in bytes.
    pub mrrs: u32,
    /// Link Capabilities: generation and lane count.
    pub link_cap_gen: u8,
    pub link_cap_width: u8,
    /// Link Status: generation and lane count.
    pub link_gen: u8,
    pub link_width: u8,
    pub dll_active: bool,
    /// Device Status error bits: correctable, non-fatal, fatal, unsupported.
    pub device_status: u16,
}

/// The Access Control Services capability with its capability and control
/// words. Bit 0 source requester-ID guard (SV), 1 translation blocking,
/// 2 P2P request redirect, 3 P2P completion redirect, 4 upstream forwarding,
/// 5 P2P egress control, 6 direct translated P2P.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Acs {
    pub offset: u16,
    pub capability: u16,
    pub control: u16,
}

impl Acs {
    pub const SOURCE_GUARD: u16 = 1 << 0;
    pub const TRANSLATION_BLOCKING: u16 = 1 << 1;
    pub const REQUEST_REDIRECT: u16 = 1 << 2;
    pub const COMPLETION_REDIRECT: u16 = 1 << 3;
    pub const UPSTREAM_FORWARDING: u16 = 1 << 4;
    pub const EGRESS_CONTROL: u16 = 1 << 5;
    pub const DIRECT_TRANSLATED: u16 = 1 << 6;

    /// Answers whether peer requests between functions below this port turn
    /// up to the root complex.
    pub const fn redirects(&self) -> bool {
        self.control & (Self::REQUEST_REDIRECT | Self::COMPLETION_REDIRECT) != 0
    }

    /// Answers whether translated peer requests stay below this port.
    pub const fn direct_translated(&self) -> bool {
        self.control & Self::DIRECT_TRANSLATED != 0
    }
}

/// The Downstream Port Containment capability.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dpc {
    pub offset: u16,
    pub capability: u16,
    pub control: u16,
    pub status: u16,
    pub source: u16,
}

impl Dpc {
    /// Answers whether containment holds the link down.
    pub const fn triggered(&self) -> bool {
        self.status & 1 != 0
    }
}

/// The Advanced Error Reporting capability.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Aer {
    pub offset: u16,
    pub uncorrectable_status: u32,
    pub uncorrectable_mask: u32,
    pub uncorrectable_severity: u32,
    pub correctable_status: u32,
    pub correctable_mask: u32,
}

impl Aer {
    /// Unmasked uncorrectable errors the severity register marks fatal.
    pub const fn fatal(&self) -> u32 {
        self.uncorrectable_status & !self.uncorrectable_mask & self.uncorrectable_severity
    }

    /// Unmasked uncorrectable errors the severity register marks non-fatal.
    pub const fn nonfatal(&self) -> u32 {
        self.uncorrectable_status & !self.uncorrectable_mask & !self.uncorrectable_severity
    }

    /// Unmasked correctable errors.
    pub const fn correctable(&self) -> u32 {
        self.correctable_status & !self.correctable_mask
    }
}

/// One capability header: its id, its offset and its list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capability {
    pub id: u16,
    pub offset: u16,
    pub extended: bool,
}

/// Everything the capability walk finds in one function's config space.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    /// Bytes of configuration space the reader received.
    pub size: u32,
    pub header_type: u8,
    pub pcie: Option<Pcie>,
    pub acs: Option<Acs>,
    pub dpc: Option<Dpc>,
    pub aer: Option<Aer>,
    pub serial: Option<u64>,
    pub sriov: Option<u16>,
    /// Offsets of the CXL DVSEC structures.
    pub cxl: Vec<u16>,
    pub list: Vec<Capability>,
}

fn byte(bytes: &[u8], at: usize) -> Option<u8> {
    bytes.get(at).copied()
}

fn word(bytes: &[u8], at: usize) -> Option<u16> {
    let slice = bytes.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn dword(bytes: &[u8], at: usize) -> Option<u32> {
    let slice = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn payload(code: u16) -> u32 {
    128u32 << (code & 0x7)
}

fn offset_u16(at: usize) -> u16 {
    u16::try_from(at).unwrap_or(u16::MAX)
}

impl Capabilities {
    /// Walks both capability lists of one configuration space image.
    pub fn parse(bytes: &[u8]) -> Self {
        let mut out = Self {
            size: u32::try_from(bytes.len()).unwrap_or(u32::MAX),
            header_type: byte(bytes, 0x0e).map_or(0, |value| value & 0x7f),
            ..Self::default()
        };
        let status = word(bytes, 0x06).unwrap_or(0);
        if status & (1 << 4) != 0 {
            out.walk_standard(bytes);
        }
        if out.pcie.is_some() && bytes.len() > 0x100 {
            out.walk_extended(bytes);
        }
        out
    }

    fn walk_standard(&mut self, bytes: &[u8]) {
        let mut at = usize::from(byte(bytes, 0x34).unwrap_or(0) & 0xfc);
        let mut seen = 0;
        while at >= 0x40 && seen < 48 {
            seen += 1;
            let (Some(id), Some(next)) = (byte(bytes, at), byte(bytes, at + 1)) else {
                break;
            };
            self.list.push(Capability {
                id: id.into(),
                offset: offset_u16(at),
                extended: false,
            });
            if id == CAP_PCIE {
                self.pcie = Self::pcie(bytes, at);
            }
            at = usize::from(next & 0xfc);
        }
    }

    fn pcie(bytes: &[u8], at: usize) -> Option<Pcie> {
        let flags = word(bytes, at + 0x02)?;
        let devcap = dword(bytes, at + 0x04)?;
        let devctl = word(bytes, at + 0x08)?;
        let devsta = word(bytes, at + 0x0a)?;
        let linkcap = dword(bytes, at + 0x0c)?;
        let linksta = word(bytes, at + 0x12)?;
        let low = |value: u32| u8::try_from(value & 0xff).unwrap_or(0);
        Some(Pcie {
            offset: offset_u16(at),
            port_type: PortType::from_bits(low(u32::from(flags >> 4) & 0xf)),
            version: low(u32::from(flags) & 0xf),
            slot: flags & (1 << 8) != 0,
            mps_supported: payload(u16::try_from(devcap & 0x7).unwrap_or(0)),
            mps: payload((devctl >> 5) & 0x7),
            mrrs: payload((devctl >> 12) & 0x7),
            link_cap_gen: low(linkcap & 0xf),
            link_cap_width: low((linkcap >> 4) & 0x3f),
            link_gen: low(u32::from(linksta) & 0xf),
            link_width: low(u32::from(linksta >> 4) & 0x3f),
            dll_active: linksta & (1 << 13) != 0,
            device_status: devsta & 0xf,
        })
    }

    fn walk_extended(&mut self, bytes: &[u8]) {
        let mut at = 0x100usize;
        let mut seen = 0;
        while at >= 0x100 && seen < 256 {
            seen += 1;
            let Some(header) = dword(bytes, at) else { break };
            if header == 0 || header == u32::MAX {
                break;
            }
            let id = u16::try_from(header & 0xffff).unwrap_or(0);
            let next = usize::try_from((header >> 20) & 0xffc).unwrap_or(0);
            self.list.push(Capability {
                id,
                offset: offset_u16(at),
                extended: true,
            });
            match id {
                EXT_AER => {
                    self.aer = (|| {
                        Some(Aer {
                            offset: offset_u16(at),
                            uncorrectable_status: dword(bytes, at + 0x04)?,
                            uncorrectable_mask: dword(bytes, at + 0x08)?,
                            uncorrectable_severity: dword(bytes, at + 0x0c)?,
                            correctable_status: dword(bytes, at + 0x10)?,
                            correctable_mask: dword(bytes, at + 0x14)?,
                        })
                    })();
                }
                EXT_DSN => {
                    self.serial = (|| {
                        let low = dword(bytes, at + 0x04)?;
                        let high = dword(bytes, at + 0x08)?;
                        Some((u64::from(high) << 32) | u64::from(low))
                    })();
                }
                EXT_ACS => {
                    self.acs = (|| {
                        Some(Acs {
                            offset: offset_u16(at),
                            capability: word(bytes, at + 0x04)?,
                            control: word(bytes, at + 0x06)?,
                        })
                    })();
                }
                EXT_SRIOV => self.sriov = Some(offset_u16(at)),
                EXT_DPC => {
                    self.dpc = (|| {
                        Some(Dpc {
                            offset: offset_u16(at),
                            capability: word(bytes, at + 0x04)?,
                            control: word(bytes, at + 0x06)?,
                            status: word(bytes, at + 0x08)?,
                            source: word(bytes, at + 0x0a)?,
                        })
                    })();
                }
                EXT_DVSEC if word(bytes, at + 0x04) == Some(DVSEC_VENDOR_CXL) => {
                    self.cxl.push(offset_u16(at));
                }
                _ => {}
            }
            at = next;
        }
    }
}
