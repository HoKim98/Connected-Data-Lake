//! Driverless RNGD ownership over virt-pci.
//!
//! This path reaches the accelerator through vfio-pci alone. It resolves the
//! function by its PCI identity, takes ownership with `wasm-direct-core`'s
//! [`PciDevice`], and addresses BAR0, BAR2 and BAR4 directly. The vendor
//! kernel driver, its `/dev/rngd` nodes and its ioctl numbers stay outside
//! this module.
//!
//! `docs/furiosa/rngd/VIRT_PCI.md` carries the PCI identity, the BAR layout,
//! every register write the bring-up performs, the DMA ownership rules, the
//! operator's vfio-pci binding steps, and the contracts hardware establishes.

use std::{fs, io::Read, path::Path};

use wasm_direct_core::{
    RuntimeBuilder,
    buf::Buf,
    default::TryDefault,
    mmap::Mmap,
    sys::bus::pci::{PciBusAddr, PciDevice},
};

use super::{
    pcie, pcie_mapping,
    queue::{BAR_BYTES, PeRange},
};
use crate::{
    Error, Result,
    arch::furiosa::PCI_VENDOR_ID,
    pci::{Address, Identity},
};

/// Device identity the RNGD endpoint publishes in its configuration header,
/// paired with [`PCI_VENDOR_ID`] as `1ed2:0001`.
pub const PCI_DEVICE_ID: u16 = 0x0001;

/// Standard BARs a PCI endpoint header declares.
pub const BARS: usize = 6;

/// BAR index carrying the PLDA bridge and the RNGD MSI-X source block.
pub const BAR_CONTROL: u8 = 0;

/// BAR index carrying the per-processing-element submission rings.
pub const BAR_QUEUE: u8 = 2;

/// BAR index carrying the host-visible device memory aperture.
pub const BAR_MEMORY: u8 = 4;

/// Bytes of BAR0 the RNGD MSI-X source window covers, which holds the source
/// status word at [`pcie::MANAGEMENT_SOURCE_STATUS`] and the write-one-clear
/// word at [`pcie::MANAGEMENT_SOURCE_CLEAR`].
pub const MANAGEMENT_BYTES: usize = 0x3000;

/// Base of the processing-element DRAM window the bring-up programs.
pub const PE_WINDOW_BASE: u64 = 0xc020000000;

/// Bytes the processing-element DRAM window covers.
pub const PE_WINDOW_SIZE: u64 = (48 << 30) - (512 << 20);

/// Displacement a PE-visible address adds to reach its PDMA address, the
/// 256 MiB the physical function's window carries.
pub const PE_WINDOW_DISPLACEMENT: u64 = 0x10000000;

/// PDMA address of the service firmware image.
pub const FIRMWARE_STAGING: u64 = 0xc020100000;

/// True when a configuration header names the RNGD function this path drives.
pub const fn is_rngd(identity: &Identity) -> bool {
    identity.vendor == PCI_VENDOR_ID && identity.device == PCI_DEVICE_ID
}

/// Read the 64-byte configuration header of `address` under `sysfs` and
/// answer the endpoint identity it carries. Linux serves this header to an
/// unprivileged reader, so the driverless path recognizes the function before
/// it changes any PCI state.
pub fn identity(sysfs: &Path, address: Address) -> Result<Identity> {
    let path = sysfs
        .join("bus/pci/devices")
        .join(address.to_string())
        .join("config");
    let mut header = [0; 64];
    fs::File::open(&path)
        .and_then(|mut file| file.read_exact(&mut header))
        .map_err(|source| Error::Io { path, source })?;
    Identity::from_config(&header).ok_or(Error::Invalid(
        "PCI configuration header is not an ordinary endpoint header",
    ))
}

/// Byte sizes of the six standard BARs, read from the function's sysfs
/// resource table. Each line holds `start end flags` in hexadecimal, and a
/// BAR the function leaves unimplemented answers zero.
pub fn bar_sizes(sysfs: &Path, address: Address) -> Result<[u64; BARS]> {
    let path = sysfs
        .join("bus/pci/devices")
        .join(address.to_string())
        .join("resource");
    let text = fs::read_to_string(&path)
        .map_err(|source| Error::Io { path, source })?;
    if text.lines().count() < BARS {
        return Err(Error::Invalid(
            "PCI resource table holds fewer than six standard BARs",
        ));
    }
    let mut sizes = [0; BARS];
    for (size, line) in sizes.iter_mut().zip(text.lines()) {
        let mut fields = line.split_whitespace();
        let start = resource_field(fields.next())?;
        let end = resource_field(fields.next())?;
        resource_field(fields.next())?;
        *size = if start == 0 && end == 0 {
            0
        } else {
            end.checked_sub(start)
                .and_then(|span| span.checked_add(1))
                .ok_or(Error::Invalid("PCI resource extent is empty"))?
        };
    }
    Ok(sizes)
}

fn resource_field(text: Option<&str>) -> Result<u64> {
    text.and_then(|value| value.strip_prefix("0x"))
        .and_then(|value| u64::from_str_radix(value, 16).ok())
        .ok_or(Error::Invalid("PCI resource table holds a malformed word"))
}

/// One mapped extent inside one BAR. Offsets are BAR-relative, which is the
/// namespace both the PLDA register contracts and the queue contracts use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    bar: u8,
    offset: u64,
    bytes: usize,
}

impl Window {
    /// Establish a window inside a standard BAR, requiring a positive extent
    /// that a page-granular mapping reaches.
    pub fn new(bar: u8, offset: u64, bytes: usize) -> Result<Self> {
        if usize::from(bar) >= BARS {
            return Err(Error::Invalid(
                "PCI BAR index exceeds the six standard BARs",
            ));
        }
        if bytes == 0 {
            return Err(Error::Invalid("BAR window holds no bytes"));
        }
        let extent = u64::try_from(bytes).map_err(|_| {
            Error::Invalid("BAR window extent exceeds an address")
        })?;
        offset.checked_add(extent).ok_or(Error::Invalid(
            "BAR window ends beyond the address space",
        ))?;
        Ok(Self { bar, offset, bytes })
    }

    /// BAR this window sits in.
    pub const fn bar(self) -> u8 {
        self.bar
    }

    /// BAR-relative byte offset this window starts at.
    pub const fn offset(self) -> u64 {
        self.offset
    }

    /// Bytes this window covers.
    pub const fn bytes(self) -> usize {
        self.bytes
    }

    /// Last BAR-relative address this window carries.
    pub fn last(self) -> Result<u64> {
        let extent = u64::try_from(self.bytes).map_err(|_| {
            Error::Invalid("BAR window extent exceeds an address")
        })?;
        self.offset
            .checked_add(extent)
            .and_then(|end| end.checked_sub(1))
            .ok_or(Error::Invalid("BAR window ends beyond the address space"))
    }

    /// True when a BAR of `bar_bytes` contains this whole window.
    pub fn fits(self, bar_bytes: u64) -> Result<bool> {
        Ok(bar_bytes > self.last()?)
    }

    /// Offset of a 32-bit register inside this window. An address below the
    /// window, an address at or past the window's last complete word, and a
    /// misaligned address each answer with an error value.
    pub fn register(self, address: u64) -> Result<usize> {
        let last = self
            .bytes
            .checked_sub(4)
            .ok_or(Error::Invalid("BAR window holds no 32-bit register"))?;
        address
            .checked_sub(self.offset)
            .and_then(|value| usize::try_from(value).ok())
            .filter(|&value| value % 4 == 0 && value <= last)
            .ok_or(Error::Invalid(
                "register lies outside the mapped BAR window",
            ))
    }
}

/// BAR0 window covering the PLDA bridge register block.
pub const BRIDGE_WINDOW: Window = Window {
    bar: BAR_CONTROL,
    offset: pcie::BRIDGE,
    bytes: pcie_mapping::MAPPED_BYTES,
};

/// BAR0 window covering the RNGD MSI-X interrupt source block, a namespace
/// separate from the PLDA bridge.
pub const MANAGEMENT_WINDOW: Window = Window {
    bar: BAR_CONTROL,
    offset: pcie::MSIX,
    bytes: MANAGEMENT_BYTES,
};

/// BAR2 window carrying one processing-element range's submission ring, at
/// the stride the RNGD queue contract declares.
pub fn queue_window(range: PeRange) -> Result<Window> {
    let offset = u64::try_from(range.bar_offset())
        .map_err(|_| Error::Invalid("BAR2 queue offset is negative"))?;
    Window::new(BAR_QUEUE, offset, BAR_BYTES)
}

/// PDMA address of a PE-visible address inside the programmed DRAM window.
/// The physical function's window carries the 256 MiB displacement, so the
/// two namespaces name the same device memory through different bases.
pub fn pdma_address(pe_address: u64) -> Result<u64> {
    let window =
        PE_WINDOW_BASE
            .checked_add(PE_WINDOW_SIZE)
            .ok_or(Error::Invalid(
                "PE DRAM window ends beyond the address space",
            ))?;
    pe_address
        .checked_add(PE_WINDOW_DISPLACEMENT)
        .filter(|address| (PE_WINDOW_BASE..window).contains(address))
        .ok_or(Error::Invalid(
            "PE address lies outside the programmed DRAM window",
        ))
}

/// PLDA plan that copies one pinned host buffer into device memory over a
/// reserved physical-function channel. `host` is the IOVA the VFIO container
/// carries for the buffer and `device` is the AXI master 0 address.
pub fn host_to_device(
    channel: u8,
    host: u64,
    device: u64,
    bytes: u32,
) -> Result<pcie::Transfer> {
    plan(channel, pcie::Direction::HostToDevice, host, device, bytes)
}

/// PLDA plan that copies device memory back into one pinned host buffer over
/// a reserved physical-function channel.
pub fn device_to_host(
    channel: u8,
    device: u64,
    host: u64,
    bytes: u32,
) -> Result<pcie::Transfer> {
    plan(channel, pcie::Direction::DeviceToHost, device, host, bytes)
}

fn plan(
    channel: u8,
    direction: pcie::Direction,
    source: u64,
    destination: u64,
    bytes: u32,
) -> Result<pcie::Transfer> {
    if channel >= pcie::CHANNELS {
        return Err(Error::Invalid(
            "PLDA channel index exceeds the function's channels",
        ));
    }
    Ok(pcie::Transfer {
        function: pcie::Function::Physical,
        channel,
        direction,
        source,
        destination,
        length: bytes,
        scatter_gather: None,
    })
}

/// Stages of the driverless bring-up, in the order the opener performs them.
/// Each stage names one contract. A stage this specification carries answers
/// [`Stage::established`] with true; the remaining stages name the contract
/// hardware establishes, and the opener answers with that name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// Bind vfio-pci, open the VFIO device fd, map BAR0 and the configuration
    /// space, and enable bus mastering through [`PciDevice`].
    OpenFunction,
    /// Match the configuration header against `1ed2:0001`.
    MatchIdentity,
    /// Read `PLDA_BRIDGE_VER` at BAR0 `40000000h` and require product `511h`.
    ReadBridgeVersion,
    /// Read `PCIE_BASIC_STATUS` at BAR0 `40000018h` and require a negotiated
    /// lane count.
    ReadLinkStatus,
    /// Clear each channel's START bit at BAR0 `4000041ch + channel*40h` and
    /// acknowledge stale DMA status at BAR0 `4000018ch`.
    QuiesceChannels,
    /// Copy the bootloader into device memory over a reserved PLDA channel.
    StageBootloader,
    /// Release the processing-element reset so the staged bootloader runs.
    ReleasePeReset,
    /// Program the PE DRAM window at [`PE_WINDOW_BASE`] with
    /// [`PE_WINDOW_SIZE`].
    ProgramPeWindow,
    /// Copy the service firmware to [`FIRMWARE_STAGING`] over a reserved PLDA
    /// channel and read it back.
    StageFirmware,
    /// Map the PE0 submission ring in BAR2 and open its completion region.
    OpenSubmissionPath,
}

impl Stage {
    /// Every stage, in the order the opener performs it.
    pub const ORDER: [Self; 10] = [
        Self::OpenFunction,
        Self::MatchIdentity,
        Self::ReadBridgeVersion,
        Self::ReadLinkStatus,
        Self::QuiesceChannels,
        Self::StageBootloader,
        Self::ReleasePeReset,
        Self::ProgramPeWindow,
        Self::StageFirmware,
        Self::OpenSubmissionPath,
    ];

    /// The contract this stage rests on. For a stage hardware establishes,
    /// this is the error text the opener answers with.
    pub const fn contract(self) -> &'static str {
        match self {
            Self::OpenFunction => {
                "vfio-pci function ownership through wasm-direct-core PciDevice"
            }
            Self::MatchIdentity => {
                "RNGD PCI identity 1ed2:0001 in the configuration header"
            }
            Self::ReadBridgeVersion => {
                "PLDA bridge version register at BAR0 40000000h"
            }
            Self::ReadLinkStatus => {
                "PLDA PCIe basic status register at BAR0 40000018h"
            }
            Self::QuiesceChannels => {
                "PLDA channel control and host status registers at BAR0 \
                 4000041ch and 4000018ch"
            }
            Self::StageBootloader => {
                "RNGD bootloader staging destination address in BAR0 \
                 awaits hardware"
            }
            Self::ReleasePeReset => {
                "RNGD processing-element reset-release register in BAR0 \
                 awaits hardware"
            }
            Self::ProgramPeWindow => {
                "RNGD PE DRAM window base and size register block in BAR0 \
                 awaits hardware"
            }
            Self::StageFirmware => {
                "RNGD firmware staging address c020100000h in the programmed \
                 PE DRAM window"
            }
            Self::OpenSubmissionPath => {
                "RNGD PE completion region location inside BAR2 awaits \
                 hardware"
            }
        }
    }

    /// True when this specification carries the stage's contract, so the
    /// opener performs the stage instead of naming it.
    pub const fn established(self) -> bool {
        match self {
            Self::OpenFunction
            | Self::MatchIdentity
            | Self::ReadBridgeVersion
            | Self::ReadLinkStatus
            | Self::QuiesceChannels
            | Self::StageFirmware => true,
            Self::StageBootloader
            | Self::ReleasePeReset
            | Self::ProgramPeWindow
            | Self::OpenSubmissionPath => false,
        }
    }
}

/// The first stage whose contract hardware establishes. The driverless opener
/// performs every earlier stage and answers with this stage's contract name.
pub const PENDING: Stage = Stage::StageBootloader;

/// Error value the driverless opener answers with once it has performed every
/// stage this specification carries.
pub const fn pending_refusal() -> Error {
    Error::Unavailable(PENDING.contract())
}

/// One driverless RNGD function: vfio-pci ownership of the endpoint, the
/// identity that selected it, and the BAR geometry the bring-up addresses.
pub struct Function {
    address: Address,
    identity: Identity,
    sizes: [u64; BARS],
    device: PciDevice,
}

impl Function {
    /// Resolve `address` by PCI identity and take the function through
    /// vfio-pci.
    ///
    /// [`PciDevice::open`] detects the IOMMU group, writes the driver
    /// override, binds vfio-pci (or `uio_pci_generic` for a function with no
    /// IOMMU group), opens the VFIO device fd, maps BAR0 and the
    /// configuration space, enables bus mastering and disables INTx. The
    /// vendor driver stays closed throughout.
    ///
    /// The opener builds a `wasm-direct-core` local runtime for the duration
    /// of this call, since `PciDevice::open` is asynchronous. The mappings
    /// and descriptors the call answers with outlive that runtime.
    pub fn open(address: Address) -> Result<Self> {
        let sysfs = Path::new("/sys");
        let identity = identity(sysfs, address)?;
        if !is_rngd(&identity) {
            return Err(Error::Invalid(
                "PCI function is not a FuriosaAI RNGD endpoint",
            ));
        }
        let sizes = bar_sizes(sysfs, address)?;
        let bus: PciBusAddr =
            address.to_string().parse().map_err(Error::Mapping)?;
        let runtime = RuntimeBuilder::try_default()
            .and_then(RuntimeBuilder::build_local)
            .map_err(Error::Mapping)?;
        let device = runtime
            .block_on(PciDevice::open(bus))
            .map_err(Error::Mapping)?;
        Ok(Self {
            address,
            identity,
            sizes,
            device,
        })
    }

    /// Bus address this function answers at.
    pub const fn address(&self) -> Address {
        self.address
    }

    /// Configuration header identity that selected this function.
    pub const fn identity(&self) -> Identity {
        self.identity
    }

    /// Byte size of one standard BAR, as the sysfs resource table reports it.
    pub fn bar_size(&self, bar: u8) -> Result<u64> {
        self.sizes
            .get(usize::from(bar))
            .copied()
            .ok_or(Error::Invalid(
                "PCI BAR index exceeds the six standard BARs",
            ))
    }

    /// Bytes of BAR0 the VFIO mapping covers.
    pub fn control_bytes(&self) -> usize {
        Buf::len(&self.device)
    }

    /// True when the BAR0 mapping contains a BAR0 window whole.
    pub fn covers(&self, window: Window) -> Result<bool> {
        if window.bar() != BAR_CONTROL {
            return Err(Error::Invalid(
                "the BAR0 mapping holds only BAR0 windows",
            ));
        }
        let bytes = u64::try_from(self.control_bytes())
            .map_err(|_| Error::Invalid("BAR0 mapping exceeds an address"))?;
        window.fits(bytes)
    }

    /// Map one window of BAR2 or BAR4 from the function's sysfs resource
    /// node. BAR0 already carries the mapping [`PciDevice`] owns, so this
    /// answers with an error value for it.
    ///
    /// # Safety
    /// The window must name device registers or device memory this handle
    /// owns exclusively, including against every other host mapping of the
    /// same function. The mapping stays accessible until drop; hot removal
    /// requires external exclusion. Every access obeys the register's width,
    /// alignment and device rules.
    pub unsafe fn map_window(&self, window: Window) -> Result<Mmap> {
        if window.bar() == BAR_CONTROL {
            return Err(Error::Invalid(
                "BAR0 is mapped through the VFIO device fd, not the sysfs \
                 resource node",
            ));
        }
        if !window.fits(self.bar_size(window.bar())?)? {
            return Err(Error::Unavailable(
                "BAR does not contain the requested window",
            ));
        }
        let offset = i64::try_from(window.offset()).map_err(|_| {
            Error::Invalid("BAR window offset exceeds a file offset")
        })?;
        let path: wasm_direct_core::path::PathBuf = format!(
            "/sys/bus/pci/devices/{}/resource{}",
            self.address,
            window.bar()
        )
        .try_into()
        .map_err(Error::Mapping)?;
        Mmap::open(path)
            .capacity(window.bytes())
            .exact_capacity()
            .offset(offset)
            .shared()
            .build()
            .map_err(Error::Mapping)
    }

    /// Hand BAR0 ownership to the PLDA bridge transport.
    pub fn into_device(self) -> PciDevice {
        self.device
    }
}
