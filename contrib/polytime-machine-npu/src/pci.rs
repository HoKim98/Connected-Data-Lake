//! PCI addresses and identities as Linux sysfs publishes them, read only.

use core::{fmt, str::FromStr};

/// A PCI function address: domain, bus, device and function.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub domain: u16,
    pub bus: u8,
    device: u8,
    function: u8,
}

impl Address {
    /// Builds an address; `None` when the device number passes 31 or the
    /// function number passes 7.
    pub const fn new(
        domain: u16,
        bus: u8,
        device: u8,
        function: u8,
    ) -> Option<Self> {
        if device > 31 || function > 7 {
            return None;
        }
        Some(Self {
            domain,
            bus,
            device,
            function,
        })
    }

    /// The device number on the bus.
    pub const fn device(self) -> u8 {
        self.device
    }

    /// The function number of the device.
    pub const fn function(self) -> u8 {
        self.function
    }
}

/// The parse error of a text other than `DDDD:BB:SS.F`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct InvalidAddress;

impl FromStr for Address {
    type Err = InvalidAddress;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let b = text.as_bytes();
        if b.len() != 12
            || b[4] != b':'
            || b[7] != b':'
            || b[10] != b'.'
            || !b
                .iter()
                .enumerate()
                .all(|(i, c)| matches!(i, 4 | 7 | 10) || c.is_ascii_hexdigit())
        {
            return Err(InvalidAddress);
        }
        let domain =
            u16::from_str_radix(&text[..4], 16).map_err(|_| InvalidAddress)?;
        let bus =
            u8::from_str_radix(&text[5..7], 16).map_err(|_| InvalidAddress)?;
        let device =
            u8::from_str_radix(&text[8..10], 16).map_err(|_| InvalidAddress)?;
        let function =
            u8::from_str_radix(&text[11..], 16).map_err(|_| InvalidAddress)?;
        Self::new(domain, bus, device, function).ok_or(InvalidAddress)
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:04x}:{:02x}:{:02x}.{:x}",
            self.domain, self.bus, self.device, self.function
        )
    }
}

/// Header data available even when an unprivileged config read stops at 64
/// bytes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub vendor: u16,
    pub device: u16,
    pub revision: u8,
    pub class: u32,
    pub subsystem_vendor: u16,
    pub subsystem_device: u16,
}

impl Identity {
    /// Only ordinary endpoint headers are accepted; bridges use a different
    /// layout.
    pub fn from_config(config: &[u8]) -> Option<Self> {
        if config.len() < 64 || config[14] & 0x7f != 0 {
            return None;
        }
        let read16 = |at| u16::from_le_bytes([config[at], config[at + 1]]);
        let vendor = read16(0);
        if vendor == 0xffff || vendor == 0 {
            return None;
        }
        Some(Self {
            vendor,
            device: read16(2),
            revision: config[8],
            class: u32::from_le_bytes([config[9], config[10], config[11], 0]),
            subsystem_vendor: read16(44),
            subsystem_device: read16(46),
        })
    }
}
