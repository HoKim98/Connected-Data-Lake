//! PCI functions as sysfs presents them: identity, binding, the place in the
//! hierarchy and the configuration-space capabilities.
//!
//! Capability offsets come from walking the capability lists inside the
//! `config` attribute, so every register this crate writes sits at an offset
//! the function itself reports.

use alloc::{format, string::String, vec::Vec};

use serde::{Deserialize, Serialize};

use crate::fault::{Result, bail};
use crate::{attr, config::Config};

/// Standard capability id of the PCI Express capability.
pub const CAP_PCIE: u16 = 0x10;
/// Extended capability id of Advanced Error Reporting.
pub const EXT_AER: u16 = 0x0001;
/// Extended capability id of the Device Serial Number.
pub const EXT_DSN: u16 = 0x0003;
/// Extended capability id of Access Control Services.
pub const EXT_ACS: u16 = 0x000d;
/// Extended capability id of Downstream Port Containment.
pub const EXT_DPC: u16 = 0x001d;

/// The configuration-space header ends here and the capabilities begin.
const HEADER_END: usize = 0x40;
/// The extended configuration space begins here.
const EXTENDED: usize = 0x100;
/// A capability list holds at most this many entries.
const LIST_ROOM: usize = 64;

/// The driver binding of a function.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Binding {
    /// The bound driver.
    pub driver: Option<String>,
    /// The `driver_override` value.
    pub driver_override: Option<String>,
}

/// The identity and binding of one function.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Function {
    /// Domain, bus, device and function, as sysfs names it.
    pub address: String,
    /// Vendor id.
    pub vendor: u16,
    /// Device id.
    pub device: u16,
    /// Class code.
    pub class: u32,
    /// NUMA node, `None` where the platform reports `-1`.
    pub numa: Option<u32>,
    /// IOMMU group.
    pub iommu_group: Option<String>,
    /// The driver binding.
    pub binding: Binding,
}

/// One capability-list entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Capability {
    /// Capability id.
    pub id: u16,
    /// Offset of the capability header.
    pub offset: u16,
    /// The entry sits in the extended list.
    pub extended: bool,
}

/// The PCI Express device/port type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PortType {
    Endpoint,
    LegacyEndpoint,
    RootPort,
    UpstreamPort,
    DownstreamPort,
    PcieToPciBridge,
    PciToPcieBridge,
    IntegratedEndpoint,
    EventCollector,
    Reserved,
}

impl PortType {
    fn from_field(field: u16) -> Self {
        match field {
            0 => Self::Endpoint,
            1 => Self::LegacyEndpoint,
            4 => Self::RootPort,
            5 => Self::UpstreamPort,
            6 => Self::DownstreamPort,
            7 => Self::PcieToPciBridge,
            8 => Self::PciToPcieBridge,
            9 => Self::IntegratedEndpoint,
            10 => Self::EventCollector,
            _ => Self::Reserved,
        }
    }
}

fn byte(config: &[u8], offset: usize) -> Option<u8> {
    config.get(offset).copied()
}

/// A little-endian 16-bit register.
pub fn word(config: &[u8], offset: usize) -> Option<u16> {
    let bytes = config.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

/// A little-endian 32-bit register.
pub fn dword(config: &[u8], offset: usize) -> Option<u32> {
    let bytes = config.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Both capability lists of one configuration space.
pub fn capabilities(config: &[u8]) -> Vec<Capability> {
    let mut found = Vec::new();
    let listed = word(config, 0x06).is_some_and(|status| status & 0x10 != 0);
    let mut offset = if listed {
        byte(config, 0x34).map_or(0, |pointer| usize::from(pointer & 0xfc))
    } else {
        0
    };
    while offset >= HEADER_END && found.len() < LIST_ROOM {
        let (Some(id), Some(next), Ok(at)) = (
            byte(config, offset),
            byte(config, offset + 1),
            u16::try_from(offset),
        ) else {
            break;
        };
        found.push(Capability {
            id: u16::from(id),
            offset: at,
            extended: false,
        });
        offset = usize::from(next & 0xfc);
    }
    let mut offset = EXTENDED;
    let mut walked = 0;
    while offset >= EXTENDED && walked < LIST_ROOM {
        let Some(header) = dword(config, offset) else {
            break;
        };
        if header == 0 || header == u32::MAX {
            break;
        }
        let (Ok(id), Ok(at), Ok(next)) = (
            u16::try_from(header & 0xffff),
            u16::try_from(offset),
            usize::try_from(header >> 20),
        ) else {
            break;
        };
        found.push(Capability {
            id,
            offset: at,
            extended: true,
        });
        offset = next & 0xffc;
        walked += 1;
    }
    found
}

/// The offset of one capability.
pub fn find(config: &[u8], id: u16, extended: bool) -> Option<usize> {
    capabilities(config)
        .into_iter()
        .find(|cap| cap.id == id && cap.extended == extended)
        .map(|cap| usize::from(cap.offset))
}

/// The PCI Express port type of one configuration space.
pub fn port_type(config: &[u8]) -> Option<PortType> {
    let pcie = find(config, CAP_PCIE, false)?;
    let flags = word(config, pcie + 2)?;
    Some(PortType::from_field((flags >> 4) & 0x0f))
}

/// Negotiated link speed (generation) and width of one configuration space.
pub fn link(config: &[u8]) -> Option<(u16, u16)> {
    let pcie = find(config, CAP_PCIE, false)?;
    let status = word(config, pcie + 0x12)?;
    Some((status & 0x0f, (status >> 4) & 0x3f))
}

/// The whole configuration space of a function.
pub async fn config_space(config: &Config, address: &str) -> Result<Vec<u8>> {
    attr::read(&alloc::format!("{}/config", config.device(address))).await
}

/// Writes one 16-bit register of a function's configuration space.
pub async fn write_word(
    config: &Config,
    address: &str,
    offset: usize,
    value: u16,
) -> Result<()> {
    let path = alloc::format!("{}/config", config.device(address));
    attr::write_at(&path, attr::count(offset), &value.to_le_bytes()).await
}

/// The driver binding of a function.
pub async fn binding(config: &Config, address: &str) -> Result<Binding> {
    let device = config.device(address);
    let driver = attr::link_name(&alloc::format!("{device}/driver")).await?;
    let driver_override =
        attr::text_opt(&alloc::format!("{device}/driver_override"))
            .await?
            .filter(|text| !text.is_empty() && text != "(null)");
    Ok(Binding {
        driver,
        driver_override,
    })
}

/// The identity and binding of a function.
pub async fn function(config: &Config, address: &str) -> Result<Function> {
    let device = config.device(address);
    let number = async |name: &str| -> Result<u32> {
        let text = attr::text(&alloc::format!("{device}/{name}")).await?;
        match attr::hex(&text) {
            Some(value) => Ok(value),
            None => bail!(InvalidData, "{device}/{name} reads {text}"),
        }
    };
    let vendor = u16::try_from(number("vendor").await?).unwrap_or(u16::MAX);
    let device_id = u16::try_from(number("device").await?).unwrap_or(u16::MAX);
    let class = number("class").await?;
    let numa = attr::text_opt(&alloc::format!("{device}/numa_node"))
        .await?
        .and_then(|text| text.parse::<u32>().ok());
    let iommu_group =
        attr::link_name(&alloc::format!("{device}/iommu_group")).await?;
    let binding = binding(config, address).await?;
    Ok(Function {
        address: String::from(address),
        vendor,
        device: device_id,
        class,
        numa,
        iommu_group,
        binding,
    })
}

/// Every function sysfs lists, in address order.
pub async fn addresses(config: &Config) -> Result<Vec<String>> {
    attr::names(&alloc::format!("{}/bus/pci/devices", config.sysfs)).await
}

/// Every function with the given vendor and device ids, in address order.
pub async fn matching(
    config: &Config,
    vendor: u16,
    devices: &[u16],
) -> Result<Vec<Function>> {
    let mut found = Vec::new();
    for address in addresses(config).await? {
        let device = config.device(&address);
        let id = async |name: &str| {
            attr::text(&alloc::format!("{device}/{name}"))
                .await
                .ok()
                .and_then(|text| attr::hex(&text))
                .and_then(|value| u16::try_from(value).ok())
        };
        if id("vendor").await != Some(vendor) {
            continue;
        }
        if !id("device")
            .await
            .is_some_and(|device| devices.contains(&device))
        {
            continue;
        }
        found.push(function(config, &address).await?);
    }
    Ok(found)
}

/// The functions from the root port down to `address`, `address` last.
pub async fn chain(config: &Config, address: &str) -> Result<Vec<String>> {
    let target = attr::link(&config.device(address)).await?;
    let mut chain = Vec::new();
    let mut below_root = false;
    for segment in target.split('/') {
        if segment.starts_with("pci") && segment.contains(':') {
            below_root = true;
            continue;
        }
        if below_root && is_address(segment) {
            chain.push(String::from(segment));
        }
    }
    Ok(chain)
}

/// The upstream switch port above `address`, when its parent is a switch
/// downstream port.
pub async fn switch_of(
    config: &Config,
    address: &str,
) -> Result<Option<String>> {
    let chain = chain(config, address).await?;
    let mut ports = chain.iter().rev().skip(1);
    let (Some(downstream), Some(upstream)) = (ports.next(), ports.next())
    else {
        return Ok(None);
    };
    let downstream_space = config_space(config, downstream).await?;
    let upstream_space = config_space(config, upstream).await?;
    let switched = port_type(&downstream_space)
        == Some(PortType::DownstreamPort)
        && port_type(&upstream_space) == Some(PortType::UpstreamPort);
    Ok(switched.then(|| upstream.clone()))
}

/// `IORESOURCE_PREFETCH` and `IORESOURCE_MEM_64` of a `resource` line.
const PREFETCH_64: u64 = 0x2000 | 0x10_0000;

/// Bytes of the 64-bit prefetchable BARs of one function, from its
/// `resource` attribute (one `start end flags` line per resource, the first
/// six the BARs).
pub async fn prefetch64_bytes(config: &Config, address: &str) -> Result<u64> {
    let text =
        attr::text(&format!("{}/resource", config.device(address))).await?;
    let hex = |field: &str| u64::from_str_radix(field.trim_start_matches("0x"), 16).ok();
    Ok(text
        .lines()
        .take(6)
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let (start, end, flags) = (
                hex(fields.next()?)?,
                hex(fields.next()?)?,
                hex(fields.next()?)?,
            );
            (end > start && flags & PREFETCH_64 == PREFETCH_64)
                .then(|| end - start + 1)
        })
        .sum())
}

/// Answers whether a path segment spells a PCI address `dddd:bb:dd.f`.
pub fn is_address(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    bytes.len() == 12
        && bytes[4] == b':'
        && bytes[7] == b':'
        && bytes[10] == b'.'
        && bytes.iter().enumerate().all(|(index, byte)| {
            matches!(index, 4 | 7 | 10) || byte.is_ascii_hexdigit()
        })
}
