//! PLDA PCIe control contracts derived from the RNGD 2026.3.1 driver source.
//! Plans contain ordered BAR0-relative writes; mapping, DMA ownership, memory
//! barriers and interrupt delivery belong to the caller's transport.
use crate::{Error, Result};

/// BAR0 offset of the PLDA bridge register block.
pub const BRIDGE: u64 = 0x4000_0000;
/// BAR0 offset of the RNGD MSI-X interface block, a separate namespace from
/// the PLDA bridge, declared as `MSIX_INTF_OFFSET`.
pub const MSIX: u64 = 0x4002_0000;
/// Physical DMA channels one function owns, declared as `PLDA_DMA_CH_NUM`.
pub const CHANNELS: u8 = 8;
/// Channel reservation bitmap covering every channel, declared as
/// `DMA_CH_ALL`.
pub const CHANNEL_MASK_ALL: u8 = 0xff;
/// Byte stride between two channel register blocks, declared as
/// `PLDA_DMA_CH_OFFSET`.
pub const CHANNEL_STRIDE: u64 = 0x40;
/// Address bits the driver's coherent DMA mask supplies, from
/// `dma_set_mask_and_coherent(&pdev->dev, DMA_BIT_MASK(47))`.
pub const DMA_ADDRESS_BITS: u8 = 47;
/// Bytes one packed PLDA scatter/gather descriptor occupies.
pub const DESCRIPTOR_BYTES: usize = 32;
/// Byte alignment the controller requires of a descriptor-list address.
pub const DESCRIPTOR_ALIGNMENT: u64 = 32;
/// Bytes one descriptor moves at its widest, from the 24-bit page-size field
/// and `PLDA_PAGE_SHIFT` of 24, with the zero encoding denoting this extent.
pub const MAX_DESCRIPTOR_TRANSFER: u32 = 1 << 24;
/// Bytes the channel LENGTH register accepts, declared as
/// `PLDA_DMA_LENGTH_MAX` of `SZ_4G`, which covers the whole 32-bit register.
pub const MAX_TRANSFER_LENGTH: u64 = 1 << 32;
/// Bridge product identity the driver expects, declared as
/// `PLDA_BRIDGE_PRODUCT_ID`.
pub const PRODUCT_ID: u32 = 0x511;
/// Host status and mask bits the DMA channels own, declared as
/// `NPU_PDMA_IRQ_MASK`: end bits 0-7 and error bits 8-15.
pub const DMA_INTERRUPT_MASK: u32 = 0x0000_ffff;
/// MSI-X vectors the driver requests at most, declared as
/// `PLDA_MSI_IRQ_NUM`.
pub const MSI_VECTORS: u8 = 32;
/// First vector index the local interrupt sources occupy, declared as
/// `PLDA_LOCAL_IRQ_START`.
pub const LOCAL_VECTOR_START: u8 = 24;
/// Local interrupt vectors, declared as `PLDA_LOCAL_IRQ_NUM`.
pub const LOCAL_VECTORS: u8 = 8;
/// Processing-element sources the MSI-X status word carries in bits 0-7,
/// declared as `pe_int_status` of `msix_int_src_status_t`.
pub const PROCESSING_ELEMENT_SOURCES: u8 = 8;
/// Management doorbells the MSI-X status word carries in bits 8-23, declared
/// as `soc_int_status` of `msix_int_src_status_t`.
pub const MANAGEMENT_DOORBELLS: u8 = 16;
/// Value the driver's host mask holds after `npu_setup_irqs` clears all three
/// of its fields.
pub const INITIAL_HOST_MASK: u32 = 0;

/// Place `value` in the field the driver's tables declare at `offset` with
/// `width` bits.
const fn place(value: u32, offset: u32, width: u32) -> u32 {
    let mask = if width >= 32 { u32::MAX } else { (1 << width) - 1 };
    (value & mask) << offset
}

/// Read the field the driver's tables declare at `offset` with `width` bits,
/// aligned to bit zero.
const fn read(word: u32, offset: u32, width: u32) -> u32 {
    let mask = if width >= 32 { u32::MAX } else { (1 << width) - 1 };
    (word >> offset) & mask
}

/// Place a flag at `offset`.
const fn flag(value: bool, offset: u32) -> u32 {
    if value { 1 << offset } else { 0 }
}

/// Split an address into the low and high register words the channel block
/// takes, keeping byte order explicit.
const fn halves(address: u64) -> [u32; 2] {
    let bytes = address.to_le_bytes();
    [
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
    ]
}

/// Packed PLDA descriptor with host-owned initial status zero. Bitfield modes
/// are explicit so callers can represent the driver's descriptor contracts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Descriptor {
    /// Request a status write-back for this descriptor, at control bit 0.
    pub request_status: bool,
    /// Descriptor type, at control bits 1-3.
    pub descriptor_type: u8,
    /// Interrupt condition, at control bits 4-7.
    pub interrupt_condition: u8,
    /// Bytes this descriptor moves, at control bits 8-31.
    pub length: u32,
    /// Stop condition, at link-word bits 0-3.
    pub stop_condition: u8,
    /// Next-descriptor readiness, at link-word bit 4.
    pub next_ready: bool,
    /// Address of the next descriptor, at link-word bits 5-63.
    pub next_address: u64,
    /// Source address this descriptor reads.
    pub source: u64,
    /// Destination address this descriptor writes.
    pub destination: u64,
}

impl Descriptor {
    /// Pack the descriptor little-endian with status zero, establishing the
    /// field widths, the 32-byte next-pointer alignment and the 47-bit
    /// address extents the driver's contract carries.
    pub fn encode(self) -> Result<[u8; DESCRIPTOR_BYTES]> {
        let limit = 1_u64 << DMA_ADDRESS_BITS;
        if self.descriptor_type > 7 || self.interrupt_condition > 15
            || self.stop_condition > 15 || self.length == 0
            || self.length > MAX_DESCRIPTOR_TRANSFER
            || self.next_address % DESCRIPTOR_ALIGNMENT != 0
            || self.next_address >= limit
            || self.source >= limit || self.destination >= limit
            || self.source + u64::from(self.length) > limit
            || self.destination + u64::from(self.length) > limit
        {
            return Err(Error::Invalid("PLDA descriptor field or address extent"));
        }
        // The zero 24-bit length representation denotes exactly 16 MiB.
        let control = flag(self.request_status, 0)
            | place(u32::from(self.descriptor_type), 1, 3)
            | place(u32::from(self.interrupt_condition), 4, 4)
            | place(self.length, 8, 24);
        let next = self.next_address | (u64::from(self.next_ready) << 4)
            | u64::from(self.stop_condition);
        let mut bytes = [0; DESCRIPTOR_BYTES];
        bytes[4..8].copy_from_slice(&control.to_le_bytes());
        bytes[8..16].copy_from_slice(&next.to_le_bytes());
        bytes[16..24].copy_from_slice(&self.source.to_le_bytes());
        bytes[24..32].copy_from_slice(&self.destination.to_le_bytes());
        Ok(bytes)
    }
}

/// PCI function whose register block a plan addresses. The two functions hold
/// the same layout at different displacements.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Function {
    /// The physical function, whose DMA block starts at `PCIE_DMA_OFFSET`
    /// `0x400`.
    Physical,
    /// A virtual function, whose DMA block starts at `PCIE_DMA_OFFSET` `0x0`
    /// and whose interrupt block sits `0x3000` above the physical one.
    Virtual,
}

impl Function {
    /// Displacement this function subtracts from a PLDA DMA register offset.
    const fn dma_displacement(self) -> u64 {
        match self {
            Self::Physical => 0,
            Self::Virtual => 0x400,
        }
    }

    /// Displacement this function adds to a PLDA interrupt register offset.
    const fn interrupt_displacement(self) -> u64 {
        match self {
            Self::Physical => 0,
            Self::Virtual => 0x3000,
        }
    }

    /// Channel numbering is relative to the function's mapped register block.
    pub fn channel_register(self, channel: u8, register: u16) -> Result<u64> {
        if channel >= CHANNELS || !(0x400..=0x428).contains(&register)
            || register % 4 != 0
        {
            return Err(Error::Invalid("PLDA channel/register outside DMA block"));
        }
        Ok(BRIDGE + u64::from(register) - self.dma_displacement()
            + u64::from(channel) * CHANNEL_STRIDE)
    }

    /// Bridge version register, `PLDA_BRIDGE_VER` at offset zero.
    pub const fn bridge_version(self) -> u64 {
        BRIDGE + self.interrupt_displacement()
    }

    /// PCIe link status register, `PLDA_PCIE_BASIC_STATUS` at offset `0x18`.
    pub const fn link_status(self) -> u64 {
        BRIDGE + 0x18 + self.interrupt_displacement()
    }

    /// Host interrupt status register, `PLDA_ISTATUS_HOST`.
    pub const fn host_interrupt_status(self) -> u64 {
        BRIDGE + 0x18c + self.interrupt_displacement()
    }

    /// Host interrupt mask register, `PLDA_IMASK_HOST`.
    pub const fn host_interrupt_mask(self) -> u64 {
        BRIDGE + 0x188 + self.interrupt_displacement()
    }

    /// Local interrupt status register of this function's interrupt block,
    /// `PLDA_ISTATUS_LOCAL`. The virtual function's block sits 0x3000 above
    /// the physical one, the same displacement the host registers carry.
    pub const fn local_interrupt_status(self) -> u64 {
        BRIDGE + 0x184 + self.interrupt_displacement()
    }

    /// Local interrupt mask register of this function's interrupt block,
    /// `PLDA_IMASK_LOCAL`.
    pub const fn local_interrupt_mask(self) -> u64 {
        BRIDGE + 0x180 + self.interrupt_displacement()
    }

    /// MSI target address register, `PLDA_IMSI_ADDR`.
    pub const fn msi_address(self) -> u64 {
        BRIDGE + 0x190 + self.interrupt_displacement()
    }

    /// MSI interrupt status register, `PLDA_ISTATUS_MSI`.
    pub const fn msi_status(self) -> u64 {
        BRIDGE + 0x194 + self.interrupt_displacement()
    }

    /// Power-management interrupt status register, `PLDA_ISTATUS_PM`.
    pub const fn power_status(self) -> u64 {
        BRIDGE + 0x19c + self.interrupt_displacement()
    }
}

/// Traffic flow a transfer plan selects, which fixes the source and
/// destination interface and TLP type the parameter words carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Host memory reads and device memory writes.
    HostToDevice,
    /// Device memory reads and host memory writes.
    DeviceToHost,
    /// Peer reads and device writes, optionally over translated addresses.
    PeerToDevice {
        /// Select TLP type 5 for the translated source.
        translated: bool,
    },
    /// Device reads and peer writes, optionally over translated addresses.
    DeviceToPeer {
        /// Select TLP type 5 for the translated destination.
        translated: bool,
    },
    /// Device memory on both sides.
    DeviceToDevice,
}

impl Direction {
    /// Source and destination parameter words this flow selects.
    const fn parameters(self) -> [u32; 2] {
        let translated = place(TlpType::TranslatedMemory.id(), 16, 3);
        let device = Interface::AxiMaster0.id();
        match self {
            Self::HostToDevice => [0, device],
            Self::DeviceToHost => [device, 0],
            Self::PeerToDevice { translated: ats } => {
                [if ats { translated } else { 0 }, device]
            }
            Self::DeviceToPeer { translated: ats } => {
                [device, if ats { translated } else { 0 }]
            }
            Self::DeviceToDevice => [device, device],
        }
    }
}

/// Source/destination interface IDs declared by `plda_pcie_dma_target`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Interface {
    /// The PCIe interface, `PCIE`.
    Pcie = 0,
    /// The default AXI4 master, `AXI4MD`.
    AxiMaster = 3,
    /// AXI4 master zero, `AXI4M0`, which reaches device memory.
    AxiMaster0 = 4,
    /// AXI4 master one, `AXI4M1`.
    AxiMaster1 = 5,
    /// AXI4 master two, `AXI4M2`.
    AxiMaster2 = 6,
    /// AXI4 master three, `AXI4M3`.
    AxiMaster3 = 7,
    /// AXI4 slave zero, `AXI4S0`.
    AxiSlave0 = 8,
    /// AXI4 slave one, `AXI4S1`.
    AxiSlave1 = 9,
    /// AXI4 slave two, `AXI4S2`.
    AxiSlave2 = 10,
    /// AXI4 slave three, `AXI4S3`.
    AxiSlave3 = 11,
}

impl Interface {
    /// Interface ID the parameter word carries in bits 0-3.
    pub const fn id(self) -> u32 {
        match self {
            Self::Pcie => 0,
            Self::AxiMaster => 3,
            Self::AxiMaster0 => 4,
            Self::AxiMaster1 => 5,
            Self::AxiMaster2 => 6,
            Self::AxiMaster3 => 7,
            Self::AxiSlave0 => 8,
            Self::AxiSlave1 => 9,
            Self::AxiSlave2 => 10,
            Self::AxiSlave3 => 11,
        }
    }
}

/// Transaction-layer packet types the parameter words select.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum TlpType {
    /// `TLP_TYPE_MEMORY`.
    Memory = 0,
    /// `TLP_TYPE_MEMORY_LOCKED`.
    MemoryLocked = 1,
    /// `TLP_TYPE_IO`.
    Io = 2,
    /// `TLP_TYPE_TRANSLATION_REQ`.
    TranslationRequest = 3,
    /// `TLP_TYPE_MESSAGE`.
    Message = 4,
    /// `TLP_TYPE_MEMORY_TRANSLATED_REQ`.
    TranslatedMemory = 5,
}

impl TlpType {
    /// TLP type the parameter word carries in bits 16-18.
    pub const fn id(self) -> u32 {
        match self {
            Self::Memory => 0,
            Self::MemoryLocked => 1,
            Self::Io => 2,
            Self::TranslationRequest => 3,
            Self::Message => 4,
            Self::TranslatedMemory => 5,
        }
    }
}

/// Complete non-reserved SRCPARAM/DESTPARAM bit fields. This encodes the
/// register layout; platform support and translation privileges are external
/// preconditions, especially for non-memory and translated requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Parameters {
    /// Interface ID at bits 0-3.
    pub interface: Interface,
    /// TLP type at bits 16-18.
    pub tlp_type: TlpType,
    /// Translation-request no-write flag at bit 19.
    pub translation_request_no_write: bool,
    /// TLP attributes at bits 20-22.
    pub attributes: u8,
    /// ECRC forwarding flag at bit 23.
    pub ecrc_forward: bool,
    /// Traffic class at bits 24-26.
    pub traffic_class: u8,
}

impl Parameters {
    /// Pack the parameter word, establishing that attributes and traffic
    /// class hold three bits each.
    pub fn encode(self) -> Result<u32> {
        if self.attributes > 7 || self.traffic_class > 7 {
            return Err(Error::Invalid("PLDA TLP attributes or traffic class exceeds three bits"));
        }
        Ok(place(self.interface.id(), 0, 4)
            | place(self.tlp_type.id(), 16, 3)
            | flag(self.translation_request_no_write, 19)
            | place(u32::from(self.attributes), 20, 3)
            | flag(self.ecrc_forward, 23)
            | place(u32::from(self.traffic_class), 24, 3))
    }
}

/// Interfaces a descriptor fetch selects, a three-bit subset of the
/// source/destination interface IDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DescriptorInterface {
    /// The PCIe interface, `PCIE`.
    Pcie = 0,
    /// The default AXI4 master, `AXI4MD`.
    AxiMaster = 3,
    /// AXI4 master zero, `AXI4M0`.
    AxiMaster0 = 4,
    /// AXI4 master one, `AXI4M1`.
    AxiMaster1 = 5,
    /// AXI4 master two, `AXI4M2`.
    AxiMaster2 = 6,
    /// AXI4 master three, `AXI4M3`.
    AxiMaster3 = 7,
}

impl DescriptorInterface {
    /// Interface ID a descriptor-interface field carries.
    pub const fn id(self) -> u32 {
        match self {
            Self::Pcie => 0,
            Self::AxiMaster => 3,
            Self::AxiMaster0 => 4,
            Self::AxiMaster1 => 5,
            Self::AxiMaster2 => 6,
            Self::AxiMaster3 => 7,
        }
    }
}

/// DMA_CONTROL's named non-reserved fields. Encoding leaves DMA unstarted and
/// leaves device support for each combination of these modes open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Control {
    /// START at bit 0.
    pub start: bool,
    /// PAUSE at bit 1.
    pub pause: bool,
    /// Stop-at-length, bit 1 of the stop condition at bits 4-7.
    pub stop_when_length: bool,
    /// End-of-packet enable, bit 2 of the stop condition.
    pub enable_end_of_packet: bool,
    /// Stop-at-error, bit 3 of the stop condition.
    pub stop_when_error: bool,
    /// Interrupt at end, bit 0 of the interrupt condition at bits 8-11.
    pub irq_when_end: bool,
    /// Interrupt at error, bit 1 of the interrupt condition.
    pub irq_when_error: bool,
    /// Interrupt at end of packet, bit 2 of the interrupt condition.
    pub irq_when_end_of_packet: bool,
    /// Route interrupts to the local interface, bit 0 of the interrupt
    /// interface at bits 12-13.
    pub irq_to_local: bool,
    /// Route interrupts to the PCI interface, bit 1 of the interrupt
    /// interface.
    pub irq_to_host: bool,
    /// Descriptor-update flag at bit 23.
    pub descriptor_updated: bool,
    /// Scatter/gather enable at bit 3 and type at bits 24-25.
    pub scatter_gather: Option<ScatterGather>,
    /// First descriptor interface at bits 26-28.
    pub descriptor_interface: DescriptorInterface,
    /// Second descriptor interface at bits 29-31.
    pub second_descriptor_interface: DescriptorInterface,
}

impl Control {
    /// The length/error stop policy used by the driver's ordinary transfer.
    pub const fn transfer(scatter_gather: Option<ScatterGather>) -> Self {
        Self {
            start: true, pause: false, stop_when_length: true,
            enable_end_of_packet: false, stop_when_error: true,
            irq_when_end: true, irq_when_error: true, irq_when_end_of_packet: false,
            irq_to_local: false, irq_to_host: true, descriptor_updated: false,
            scatter_gather, descriptor_interface: DescriptorInterface::Pcie,
            second_descriptor_interface: DescriptorInterface::Pcie,
        }
    }

    /// Pack DMA_CONTROL, leaving every reserved bit zero.
    pub const fn encode(self) -> u32 {
        let mut word = flag(self.start, 0)
            | flag(self.pause, 1)
            | flag(self.stop_when_length, 5)
            | flag(self.enable_end_of_packet, 6)
            | flag(self.stop_when_error, 7)
            | flag(self.irq_when_end, 8)
            | flag(self.irq_when_error, 9)
            | flag(self.irq_when_end_of_packet, 10)
            | flag(self.irq_to_local, 12)
            | flag(self.irq_to_host, 13)
            | flag(self.descriptor_updated, 23)
            | place(self.descriptor_interface.id(), 26, 3)
            | place(self.second_descriptor_interface.id(), 29, 3);
        if let Some(mode) = self.scatter_gather {
            word |= flag(true, 3) | place(mode.bits(), 24, 2);
        }
        word
    }
}

/// Scatter/gather modes the two-bit `sg_type` field selects, which also fix
/// the side whose register holds a descriptor-list address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScatterGather {
    /// Separate descriptor lists on both sides, `sg_type` zero.
    Separate,
    /// A descriptor list on the source side alone, `sg_type` one.
    Source,
    /// A descriptor list on the destination side alone, `sg_type` two.
    Destination,
    /// One descriptor list serving both sides, `sg_type` three, the mode
    /// `npu_pdma_start_request` selects.
    Combined,
}

impl ScatterGather {
    /// Value the two-bit `sg_type` field carries.
    pub const fn bits(self) -> u32 {
        match self {
            Self::Separate => 0,
            Self::Source => 1,
            Self::Destination => 2,
            Self::Combined => 3,
        }
    }

    /// Sides whose address register holds a linear address, as source then
    /// destination.
    pub const fn linear_sides(mode: Option<Self>) -> [bool; 2] {
        match mode {
            None => [true, true],
            Some(Self::Source) => [false, true],
            Some(Self::Destination) => [true, false],
            Some(Self::Separate | Self::Combined) => [false, false],
        }
    }
}

/// One BAR0-relative register write of a published plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegisterWrite {
    /// Absolute BAR0 offset the write targets.
    pub bar0_offset: u64,
    /// Value the write publishes.
    pub value: u32,
}

/// Source/destination are mapped DMA addresses or descriptor-list addresses
/// as selected by `scatter_gather`. Descriptor interfaces use PCIe ID zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transfer {
    /// Function whose channel block the plan addresses.
    pub function: Function,
    /// Physical channel index inside that block.
    pub channel: u8,
    /// Flow the parameter words encode.
    pub direction: Direction,
    /// Source address or source descriptor-list address.
    pub source: u64,
    /// Destination address or destination descriptor-list address.
    pub destination: u64,
    /// Bytes the LENGTH register requests.
    pub length: u32,
    /// Scatter/gather mode, absent for a direct transfer.
    pub scatter_gather: Option<ScatterGather>,
}

impl Transfer {
    /// The plan `npu_pdma_start_request` publishes: one mapped descriptor
    /// list serving both sides under combined scatter/gather, carrying the
    /// request's own total size and direction.
    pub const fn request(
        function: Function,
        channel: u8,
        descriptor_list: u64,
        size: u32,
        direction: Direction,
    ) -> Self {
        Self {
            function,
            channel,
            direction,
            source: descriptor_list,
            destination: descriptor_list,
            length: size,
            scatter_gather: Some(ScatterGather::Combined),
        }
    }

    /// Parameter/address/length writes precede the final START publication.
    /// Exclusive channel ownership and valid pinned mappings are preconditions.
    pub fn writes(self) -> Result<[RegisterWrite; 8]> {
        let limit = 1_u64 << DMA_ADDRESS_BITS;
        if self.length == 0 || u64::from(self.length) > MAX_TRANSFER_LENGTH
            || self.source >= limit || self.destination >= limit
        {
            return Err(Error::Invalid("PLDA DMA address or length"));
        }
        let linear = ScatterGather::linear_sides(self.scatter_gather);
        for (address, linear) in [(self.source, linear[0]), (self.destination, linear[1])] {
            if linear && address + u64::from(self.length) > limit {
                return Err(Error::Invalid("PLDA DMA extent exceeds address mask"));
            }
            if !linear && address % DESCRIPTOR_ALIGNMENT != 0 {
                return Err(Error::Invalid("PLDA descriptor-list address must be 32-byte aligned"));
            }
        }
        let parameters = self.direction.parameters();
        let control = Control::transfer(self.scatter_gather).encode();
        let source = halves(self.source);
        let destination = halves(self.destination);
        let values = [parameters[0], parameters[1], source[0], source[1],
            destination[0], destination[1], self.length, control];
        let mut writes = [RegisterWrite { bar0_offset: 0, value: 0 }; 8];
        for (index, register) in [0x400, 0x404, 0x408, 0x40c, 0x410, 0x414, 0x418, 0x41c].into_iter().enumerate() {
            writes[index] = RegisterWrite {
                bar0_offset: self.function.channel_register(self.channel, register)?,
                value: values[index],
            };
        }
        Ok(writes)
    }
}

/// Decode of the channel status word `plda_dma_status_t` declares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status(pub u32);

impl Status {
    /// Bit 0 reports a transfer that reached the requested length.
    pub const fn reached_length(self) -> bool { self.0 & 1 != 0 }
    /// Bit 1 reports an end-of-packet observation.
    pub const fn end_of_packet(self) -> bool { self.0 & 2 != 0 }
    /// Bit 2 reports a descriptor chain that reached its end.
    pub const fn end_of_chain(self) -> bool { self.0 & 4 != 0 }
    /// Bit 6 reports a transfer a stop request ended.
    pub const fn stopped_by_user(self) -> bool { self.0 & (1 << 6) != 0 }
    /// Source error code at bits 8-11.
    pub const fn source_error(self) -> u32 { read(self.0, 8, 4) }
    /// Destination error code at bits 16-23.
    pub const fn destination_error(self) -> u32 { read(self.0, 16, 8) }
    /// Descriptor error code at bits 24-29.
    pub const fn descriptor_error(self) -> u32 { read(self.0, 24, 6) }
    /// The controller's own error flag at bit 3, which summarizes the
    /// per-side and descriptor error codes this word also carries.
    pub const fn errored(self) -> bool { self.0 & (1 << 3) != 0 }
    /// Bit 4 reports a transfer that moved beyond the requested length.
    pub const fn over_transfer(self) -> bool { self.0 & (1 << 4) != 0 }
    /// Bit 7 reports a chain that ended while its stop condition stays open.
    pub const fn incorrect_end(self) -> bool { self.0 & (1 << 7) != 0 }
    /// True when any error flag or per-side error code carries a value.
    pub const fn has_error(self) -> bool {
        self.0 & ((1 << 3) | (1 << 4) | (1 << 7) | 0xf00 | 0x3fff_0000) != 0
    }
}

/// W1C acknowledgement contains only this physical channel's observed flags.
pub fn acknowledge(function: Function, physical_channel: u8, observed: u32) -> Result<RegisterWrite> {
    if physical_channel >= CHANNELS {
        return Err(Error::Invalid("PLDA interrupt channel"));
    }
    let mask = (1_u32 << physical_channel) | (1_u32 << (physical_channel + 8));
    Ok(RegisterWrite { bar0_offset: function.host_interrupt_status(), value: observed & mask })
}

/// Decode the host interrupt word shared by DMA and management sources,
/// `plda_istatus_host_t`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostInterrupts(pub u32);

impl HostInterrupts {
    /// DMA-end bits 0-7, one per physical channel.
    pub const fn dma_end(self) -> u32 { read(self.0, 0, 8) }
    /// DMA-error bits 8-15, one per physical channel.
    pub const fn dma_error(self) -> u32 { read(self.0, 8, 8) }
    /// Local request bits 16-31.
    pub const fn local_requests(self) -> u32 { read(self.0, 16, 16) }
    /// The DMA half of the word, the span `NPU_PDMA_IRQ_MASK` names.
    pub const fn dma_requests(self) -> u32 { self.0 & DMA_INTERRUPT_MASK }
}

/// Decode the local interrupt word `plda_istatus_local_t` declares, whose
/// address-translation and power-message fields extend the DMA namespace the
/// host word shares. Each accessor returns the field's own value, aligned to
/// bit zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalInterrupts(pub u32);

impl LocalInterrupts {
    /// DMA-end bits 0-7, one per physical channel.
    pub const fn dma_end(self) -> u32 { read(self.0, 0, 8) }
    /// DMA-error bits 8-15, one per physical channel.
    pub const fn dma_error(self) -> u32 { read(self.0, 8, 8) }
    /// AXI address-translation events in bits 16-19.
    pub const fn axi_translation_events(self) -> u32 { read(self.0, 16, 4) }
    /// PCIe address-translation events in bits 20-23.
    pub const fn pcie_translation_events(self) -> u32 { read(self.0, 20, 4) }
    /// Power-management message interrupts in bits 24-31.
    pub const fn power_message_interrupts(self) -> u32 { read(self.0, 24, 8) }
}

/// Decode the bridge version word `plda_bridge_ver_t` declares, whose product
/// identity names the PLDA bridge and whose channel count names the DMA
/// engines the function reaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BridgeVersion(pub u32);

impl BridgeVersion {
    /// Bridge revision in bits 0-11.
    pub const fn version(self) -> u32 { read(self.0, 0, 12) }
    /// Product identity in bits 12-23, which reads `PRODUCT_ID` on RNGD.
    pub const fn product_id(self) -> u32 { read(self.0, 12, 12) }
    /// DMA engine count in bits 24-27.
    pub const fn dma_channels(self) -> u32 { read(self.0, 24, 4) }
    /// True when the product identity names the PLDA bridge this contract
    /// describes.
    pub const fn recognized(self) -> bool { self.product_id() == PRODUCT_ID }
}

/// Decode the PCIe link status word `pcie_basic_status_t` declares, which
/// reports the negotiated link and the payload sizes the transport obeys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkStatus(pub u32);

impl LinkStatus {
    /// Negotiated lane count in bits 0-7.
    pub const fn link_width(self) -> u32 { read(self.0, 0, 8) }
    /// Negotiated link speed in bits 8-13.
    pub const fn link_speed(self) -> u32 { read(self.0, 8, 6) }
    /// Maximum payload selector in bits 24-27.
    pub const fn max_payload(self) -> u32 { read(self.0, 24, 4) }
    /// Maximum read-request selector in bits 28-31.
    pub const fn max_read_request(self) -> u32 { read(self.0, 28, 4) }
    /// Bytes the payload selector names, from the PCIe encoding of 128 bytes
    /// shifted by the selector.
    pub const fn payload_bytes(self) -> u32 { 128 << self.max_payload() }
    /// Bytes the read-request selector names.
    pub const fn read_request_bytes(self) -> u32 { 128 << self.max_read_request() }
}

/// BAR0 offset of the RNGD MSI-X source status word.
pub const MANAGEMENT_SOURCE_STATUS: u64 = MSIX + 0x2000;
/// BAR0 offset of the RNGD MSI-X source write-one-clear word.
pub const MANAGEMENT_SOURCE_CLEAR: u64 = MSIX + 0x2010;

/// Decode the RNGD MSI-X source status word `msix_int_src_status_t` declares.
/// This namespace differs from PLDA ISTATUS_HOST: processing elements own
/// bits 0-7 and management doorbells own bits 8-23.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManagementStatus(pub u32);

impl ManagementStatus {
    /// Processing-element sources in bits 0-7.
    pub const fn processing_element_sources(self) -> u32 { read(self.0, 0, 8) }
    /// Management doorbell sources in bits 8-23.
    pub const fn doorbell_sources(self) -> u32 { read(self.0, 8, 16) }
    /// Reserved bits 24-31, which read zero on a bridge that obeys the
    /// declared layout.
    pub const fn reserved(self) -> u32 { read(self.0, 24, 8) }
}

/// W1C only the observed management doorbell source owned by the caller.
/// Doorbell indices occupy bits 8-23. This leaves vector allocation, handler
/// installation and ordered MMIO publication to the caller.
pub fn acknowledge_management(doorbell_index: u8, observed: u32) -> Result<RegisterWrite> {
    if doorbell_index >= MANAGEMENT_DOORBELLS {
        return Err(Error::Invalid("RNGD management doorbell index"));
    }
    Ok(RegisterWrite { bar0_offset: MANAGEMENT_SOURCE_CLEAR,
                       value: observed & (1_u32 << (8 + doorbell_index)) })
}

/// W1C only the observed processing-element source owned by the caller.
/// Processing-element indices occupy bits 0-7 of the same MSI-X source word,
/// so this acknowledgement preserves every management doorbell.
pub fn acknowledge_processing_element(element: u8, observed: u32) -> Result<RegisterWrite> {
    if element >= PROCESSING_ELEMENT_SOURCES {
        return Err(Error::Invalid("RNGD processing element source index"));
    }
    Ok(RegisterWrite { bar0_offset: MANAGEMENT_SOURCE_CLEAR,
                       value: observed & (1_u32 << element) })
}

/// Change only one channel's end/error interrupt-enable bits, preserving all
/// other bits from a fresh snapshot. The caller must serialize the entire
/// read/modify/write transaction with every other mask-register writer.
/// This plan alone allocates no MSI/MSI-X vector and installs no handler.
pub fn interrupt_mask(function: Function, physical_channel: u8, observed: u32,
                      end_enabled: bool, error_enabled: bool) -> Result<RegisterWrite> {
    if physical_channel >= CHANNELS {
        return Err(Error::Invalid("PLDA interrupt channel"));
    }
    let end = 1_u32 << physical_channel;
    let error = 1_u32 << (physical_channel + 8);
    let value = (observed & !(end | error))
        | if end_enabled { end } else { 0 }
        | if error_enabled { error } else { 0 };
    Ok(RegisterWrite { bar0_offset: function.host_interrupt_mask(), value })
}
