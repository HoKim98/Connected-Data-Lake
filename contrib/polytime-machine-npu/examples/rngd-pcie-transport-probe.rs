//! Enumerate the complete PCI and MMIO transport mode space in one session.
//!
//! The probe walks every PLDA DMA channel plan, every descriptor mode, every
//! DMA_CONTROL field, every interrupt mask and acknowledgement word, every
//! host, local and channel status decode, the bridge version and PCIe link
//! status words, the RNGD MSI-X source namespace with both its
//! processing-element and its management doorbell halves, the whole bridge
//! register window and the owned BAR mmap transport. Each case carries three
//! byte records: the encoding the crate produces, an expected record an
//! independent model inside this example computes from the driver's declared
//! bitfield positions, and the record the accelerator returns after the case
//! travels the host PCIe DMA path into device DRAM and back through a Tensor
//! DMA copy. A case matches when the returned record equals the model record.
//!
//! The independent model places every field by offset and width, taken from
//! `plda_regs.h` and `npu_mgmt_regs.h` as the pinned driver-source inventory
//! `tests/reference/rngd-control-source.json` records them:
//! `plda_dma_src_param_t` and `plda_dma_dest_param_t` hold the interface at
//! bits 0-3, the TLP type at 16-18, the translation-request no-write flag at
//! 19, attributes at 20-22, ECRC forwarding at 23 and traffic class at 24-26.
//! `plda_dma_control_t` holds start at 0, pause at 1, scatter/gather enable
//! at 3, the stop condition at 4-7, the interrupt condition at 8-11, the
//! interrupt interface at 12-13, descriptor update at 23, the scatter/gather
//! type at 24-25 and the two descriptor interfaces at 26-28 and 29-31.
//! `plda_pcie_dma_desc2_t` holds the status request at 0, the descriptor type
//! at 1-3, the interrupt condition at 4-7 and the length at 8-31, with the
//! stop condition at 0-3, next-ready at 4 and the next address at 5-63 of the
//! following double word. `plda_dma_status_t`, `plda_istatus_host_t`,
//! `plda_istatus_local_t`, `plda_bridge_ver_t`, `pcie_basic_status_t` and
//! `msix_int_src_status_t` supply the decode fields. Channel blocks stand
//! 0x40 apart above BAR0 `0x40000400`, and the virtual function's block
//! starts 0x400 lower while its interrupt block sits 0x3000 higher.
//!
//! The window group answers for every register offset the `PLDA_REG` address
//! map declares, so the bridge decision covers the whole namespace and the
//! DMA channels alike. The transfer group sweeps the LENGTH register
//! across the range `PLDA_DMA_LENGTH_MAX` of `SZ_4G` permits and publishes
//! the plan `npu_pdma_start_request` builds from one descriptor-list handle
//! under combined scatter/gather.
//!
//! The BAR mmap transport answers over a private sparse file that stands in
//! for BAR0, so the reservation checks, window arithmetic, register plan
//! publication, status readback, identity and link decode, stop request and
//! interrupt acknowledgement run end to end while every NPU register stays
//! untouched.
use polytime_machine_npu::arch::furiosa::rngd::{
    pcie::{
        self, BridgeVersion, Control, Descriptor, DescriptorInterface,
        Direction, Function, HostInterrupts, Interface, LinkStatus,
        LocalInterrupts, ManagementStatus, Parameters, ScatterGather, Status,
        Transfer,
    },
    pcie_mapping::{self, Bridge},
    runtime::Session,
    task,
    tuc::TensorDma,
};
use std::{
    error::Error,
    fs::OpenOptions,
    os::unix::fs::FileExt,
    thread::sleep,
    time::Duration,
};

/// Device DRAM window this probe owns: records travel to `SOURCE` and the
/// Tensor DMA engine copies them to `DESTINATION` for readback.
const SOURCE: u64 = 0x00c0_1090_0000;
const DESTINATION: u64 = 0x00c0_1090_8000;
const ROW: usize = 32;
const BATCH_BYTES: usize = 0x8000;
const ACCEPTED: u8 = 0x00;
const REJECTED: u8 = 0xff;
const CLEARED: u8 = 0xee;
const REOPEN_ATTEMPTS: u32 = 40;
const REOPEN_PAUSE: Duration = Duration::from_millis(1500);
const SETTLE_PAUSE: Duration = Duration::from_millis(200);
const ADDRESS_LIMIT: u64 = 1 << 47;
const BRIDGE_BASE: u64 = 0x4000_0000;
const WINDOW_BYTES: u64 = 0x4000;
const SOURCE_OPERAND: u64 = 0x1_0000_0000;
const DESTINATION_OPERAND: u64 = 0x2_0000_0000;
const NEXT_OPERAND: u64 = 0x3_0000_0000;
const OPERAND_LENGTH: u32 = 0x1000;
const RESERVED_CHANNELS: u8 = 0b0101_0101;
/// Mapped descriptor-list handle the driver's start-request recipe passes as
/// both source and destination, aligned to the 32-byte descriptor stride.
const DESCRIPTOR_LIST: u64 = 0x4_0000_0000;
/// Total request size the driver's start-request recipe carries.
const REQUEST_SIZE: u32 = 0x2000;

const FUNCTIONS: [(&str, Function, bool); 2] = [
    ("pf", Function::Physical, true),
    ("vf", Function::Virtual, false),
];

/// Direction label, crate mode, source `(interface, tlp)` and destination
/// `(interface, tlp)` the driver's transfer recipe selects.
const DIRECTIONS: [(&str, Direction, (u8, u8), (u8, u8)); 7] = [
    ("host-to-device", Direction::HostToDevice, (0, 0), (4, 0)),
    ("device-to-host", Direction::DeviceToHost, (4, 0), (0, 0)),
    (
        "peer-to-device",
        Direction::PeerToDevice { translated: false },
        (0, 0),
        (4, 0),
    ),
    (
        "peer-to-device-translated",
        Direction::PeerToDevice { translated: true },
        (0, 5),
        (4, 0),
    ),
    (
        "device-to-peer",
        Direction::DeviceToPeer { translated: false },
        (4, 0),
        (0, 0),
    ),
    (
        "device-to-peer-translated",
        Direction::DeviceToPeer { translated: true },
        (4, 0),
        (0, 5),
    ),
    ("device-to-device", Direction::DeviceToDevice, (4, 0), (4, 0)),
];

/// Label, crate mode, `sg_type` value, and which side stays linear.
const SCATTER_GATHER: [(&str, Option<ScatterGather>, u8, bool, bool); 5] = [
    ("direct", None, 0, true, true),
    ("sg-separate", Some(ScatterGather::Separate), 0, false, false),
    ("sg-source", Some(ScatterGather::Source), 1, false, true),
    ("sg-destination", Some(ScatterGather::Destination), 2, true, false),
    ("sg-combined", Some(ScatterGather::Combined), 3, false, false),
];

const INTERFACES: [(&str, Interface, u8); 10] = [
    ("pcie", Interface::Pcie, 0),
    ("axi-master", Interface::AxiMaster, 3),
    ("axi-master0", Interface::AxiMaster0, 4),
    ("axi-master1", Interface::AxiMaster1, 5),
    ("axi-master2", Interface::AxiMaster2, 6),
    ("axi-master3", Interface::AxiMaster3, 7),
    ("axi-slave0", Interface::AxiSlave0, 8),
    ("axi-slave1", Interface::AxiSlave1, 9),
    ("axi-slave2", Interface::AxiSlave2, 10),
    ("axi-slave3", Interface::AxiSlave3, 11),
];

const TLP_TYPES: [(&str, pcie::TlpType, u8); 6] = [
    ("memory", pcie::TlpType::Memory, 0),
    ("memory-locked", pcie::TlpType::MemoryLocked, 1),
    ("io", pcie::TlpType::Io, 2),
    ("translation-request", pcie::TlpType::TranslationRequest, 3),
    ("message", pcie::TlpType::Message, 4),
    ("translated-memory", pcie::TlpType::TranslatedMemory, 5),
];

const DESCRIPTOR_INTERFACES: [(&str, DescriptorInterface, u8); 6] = [
    ("pcie", DescriptorInterface::Pcie, 0),
    ("axi-master", DescriptorInterface::AxiMaster, 3),
    ("axi-master0", DescriptorInterface::AxiMaster0, 4),
    ("axi-master1", DescriptorInterface::AxiMaster1, 5),
    ("axi-master2", DescriptorInterface::AxiMaster2, 6),
    ("axi-master3", DescriptorInterface::AxiMaster3, 7),
];

const INTERRUPT_SNAPSHOTS: [u32; 4] =
    [0x0000_0000, 0xffff_ffff, 0x8000_0000, 0x0001_0303];
const WORD_PATTERNS: [u32; 8] = [
    0x0000_0000,
    0xffff_ffff,
    0x0000_00ff,
    0x0000_ff00,
    0xffff_0000,
    0x0001_0203,
    0xa5a5_a5a5,
    0x1234_5678,
];
const STATUS_PATTERNS: [u32; 8] = [
    0x0000_0000,
    0xffff_ffff,
    0x0000_0001,
    0x0000_0007,
    0x0000_00d8,
    0x0f00_0f00,
    0x3fff_0000,
    0x4000_0020,
];
const DOORBELL_SNAPSHOTS: [u32; 3] =
    [0x0000_0500, 0x00ff_ff00, 0xffff_ffff];

/// Every BAR0-relative register offset the `PLDA_REG` address map declares
/// outside the per-channel DMA block, so the window decision answers for the
/// whole bridge register namespace.
const PLDA_REGISTERS: [(&str, u64); 36] = [
    ("bridge-ver", 0x0),
    ("bridge-bus", 0x4),
    ("bridge-impl-if", 0x8),
    ("pcie-if-conf", 0x10),
    ("pcie-basic-conf", 0x14),
    ("pcie-basic-status", 0x18),
    ("pcie-cfgctrl", 0x84),
    ("pcie-pipe", 0x88),
    ("pcie-pci-ids", 0x98),
    ("pcie-pci-ext-lpm", 0xa4),
    ("pcie-pex-dev-ctl", 0xc0),
    ("pcie-pex-dev-ctl2", 0xc4),
    ("pcie-pex-link", 0xc8),
    ("pcie-pex-slot", 0xcc),
    ("pcie-pex-spc2", 0xd8),
    ("pcie-pex-l1ss", 0xe0),
    ("pcie-eq-preset16-lane0-3", 0x150),
    ("pcie-eq-preset16-lane4-7", 0x154),
    ("pm-conf-data", 0x174),
    ("imask-local", 0x180),
    ("istatus-local", 0x184),
    ("imask-host", 0x188),
    ("istatus-host", 0x18c),
    ("imsi-addr", 0x190),
    ("istatus-msi", 0x194),
    ("istatus-pm", 0x19c),
    ("phy-ext-cap-hdr", 0x340),
    ("phy-cap", 0x344),
    ("phy-ctrl", 0x348),
    ("phy-status", 0x34c),
    ("phy-local-data-parity-miss-status", 0x350),
    ("phy-retimer1-data-parity-miss-status", 0x354),
    ("phy-retimer2-data-parity-miss-status", 0x358),
    ("eq-tuning1", 0x35c),
    ("eq-tuning2", 0x360),
    ("eq-tuning3", 0x364),
];

/// Transfer lengths the LENGTH register carries, from one byte through the
/// widest value the 32-bit register holds inside the `SZ_4G` limit
/// `PLDA_DMA_LENGTH_MAX` declares.
const TRANSFER_LENGTHS: [u32; 7] = [
    1,
    0x20,
    0x1000,
    0x00ff_ffff,
    0x0100_0000,
    0x7fff_ffff,
    0xffff_ffff,
];

/// One enumerated transport mode: the crate's record and the model's record.
struct Case {
    group: &'static str,
    name: String,
    encoded: Vec<u8>,
    model: Vec<u8>,
}

fn padded(mut bytes: Vec<u8>) -> Vec<u8> {
    let remainder = bytes.len() % ROW;
    if remainder != 0 {
        bytes.resize(bytes.len() + ROW - remainder, 0);
    }
    bytes
}

/// Record for an encoding the contract accepts.
fn accepted(body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![ACCEPTED];
    bytes.extend_from_slice(body);
    padded(bytes)
}

/// Record for an input the contract rejects.
fn rejected() -> Vec<u8> {
    padded(vec![REJECTED])
}

fn words(values: &[u32]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(values.len() * 4);
    for value in values {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    bytes
}

fn doubles(values: &[u64]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(values.len() * 8);
    for value in values {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    bytes
}

/// Record for a single register write: address then value.
fn register_record(address: u64, value: u32) -> Vec<u8> {
    let mut body = doubles(&[address]);
    body.extend_from_slice(&words(&[value]));
    accepted(&body)
}

fn case(
    group: &'static str,
    name: String,
    encoded: Vec<u8>,
    model: Vec<u8>,
) -> Case {
    let width = encoded.len().max(model.len());
    let mut encoded = encoded;
    let mut model = model;
    encoded.resize(width, 0);
    model.resize(width, 0);
    Case {
        group,
        name,
        encoded,
        model,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Place a value in the bit field the driver's tables declare.
fn field(value: u64, offset: u32, width: u32) -> u64 {
    let mask = if width >= 64 {
        u64::MAX
    } else {
        (1_u64 << width) - 1
    };
    (value & mask) << offset
}

/// Model of the PLDA channel register address: the bridge base, the register
/// offset, the virtual function's 0x400 displacement and a 0x40 channel
/// stride.
fn model_channel_register(
    physical: bool,
    channel: u8,
    register: u16,
) -> Option<u64> {
    if channel >= 8 || register < 0x400 || register > 0x428 || register % 4 != 0
    {
        return None;
    }
    let base = if physical {
        BRIDGE_BASE
    } else {
        BRIDGE_BASE - 0x400
    };
    Some(base + u64::from(register) + u64::from(channel) * 0x40)
}

/// Model of SRCPARAM and DESTPARAM.
fn model_parameters(
    interface: u8,
    tlp_type: u8,
    no_write: bool,
    attributes: u8,
    ecrc_forward: bool,
    traffic_class: u8,
) -> Option<u32> {
    if attributes > 7 || traffic_class > 7 {
        return None;
    }
    let word = field(u64::from(interface), 0, 4)
        | field(u64::from(tlp_type), 16, 3)
        | field(u64::from(no_write), 19, 1)
        | field(u64::from(attributes), 20, 3)
        | field(u64::from(ecrc_forward), 23, 1)
        | field(u64::from(traffic_class), 24, 3);
    u32::try_from(word).ok()
}

/// Model of DMA_CONTROL in the driver's own field names.
#[derive(Clone, Copy)]
struct ControlFields {
    start: bool,
    pause: bool,
    scatter_gather_enabled: bool,
    stop_condition: u8,
    interrupt_condition: u8,
    interrupt_interface: u8,
    descriptor_updated: bool,
    scatter_gather_type: u8,
    descriptor_interface: u8,
    second_descriptor_interface: u8,
}

impl ControlFields {
    fn word(self) -> u32 {
        let word = field(u64::from(self.start), 0, 1)
            | field(u64::from(self.pause), 1, 1)
            | field(u64::from(self.scatter_gather_enabled), 3, 1)
            | field(u64::from(self.stop_condition), 4, 4)
            | field(u64::from(self.interrupt_condition), 8, 4)
            | field(u64::from(self.interrupt_interface), 12, 2)
            | field(u64::from(self.descriptor_updated), 23, 1)
            | field(u64::from(self.scatter_gather_type), 24, 2)
            | field(u64::from(self.descriptor_interface), 26, 3)
            | field(u64::from(self.second_descriptor_interface), 29, 3);
        u32::try_from(word & 0xffff_ffff).unwrap_or(0)
    }

    /// The driver's ordinary transfer policy: start, stop at length and
    /// error, interrupt at end and error, interrupt to the PCI interface.
    fn transfer(scatter_gather: Option<u8>) -> Self {
        Self {
            start: true,
            pause: false,
            scatter_gather_enabled: scatter_gather.is_some(),
            stop_condition: 0b1010,
            interrupt_condition: 0b0011,
            interrupt_interface: 0b10,
            descriptor_updated: false,
            scatter_gather_type: scatter_gather.unwrap_or(0),
            descriptor_interface: 0,
            second_descriptor_interface: 0,
        }
    }
}

/// Model of the 32-byte scatter/gather descriptor.
fn model_descriptor(
    request_status: bool,
    descriptor_type: u8,
    interrupt_condition: u8,
    length: u32,
    stop_condition: u8,
    next_ready: bool,
    next_address: u64,
    source: u64,
    destination: u64,
) -> Option<[u8; 32]> {
    let extent = |address: u64| -> bool {
        address < ADDRESS_LIMIT
            && address + u64::from(length) <= ADDRESS_LIMIT
    };
    if descriptor_type > 7
        || interrupt_condition > 15
        || stop_condition > 15
        || length == 0
        || u64::from(length) > 1 << 24
        || next_address % 32 != 0
        || next_address >= ADDRESS_LIMIT
        || !extent(source)
        || !extent(destination)
    {
        return None;
    }
    let control = field(u64::from(request_status), 0, 1)
        | field(u64::from(descriptor_type), 1, 3)
        | field(u64::from(interrupt_condition), 4, 4)
        | field(u64::from(length), 8, 24);
    let next = field(u64::from(stop_condition), 0, 4)
        | field(u64::from(next_ready), 4, 1)
        | field(next_address >> 5, 5, 59);
    let mut bytes = [0_u8; 32];
    bytes[4..8].copy_from_slice(&u32::try_from(control).ok()?.to_le_bytes());
    bytes[8..16].copy_from_slice(&next.to_le_bytes());
    bytes[16..24].copy_from_slice(&source.to_le_bytes());
    bytes[24..32].copy_from_slice(&destination.to_le_bytes());
    Some(bytes)
}

/// Model of the eight ordered register writes a transfer plan publishes.
#[allow(clippy::too_many_arguments)]
fn model_transfer(
    physical: bool,
    channel: u8,
    source_parameters: u32,
    destination_parameters: u32,
    source: u64,
    destination: u64,
    length: u32,
    scatter_gather: Option<u8>,
    source_linear: bool,
    destination_linear: bool,
) -> Option<Vec<u32>> {
    if length == 0 || source >= ADDRESS_LIMIT || destination >= ADDRESS_LIMIT {
        return None;
    }
    for (address, linear) in
        [(source, source_linear), (destination, destination_linear)]
    {
        if linear && address + u64::from(length) > ADDRESS_LIMIT {
            return None;
        }
        if !linear && address % 32 != 0 {
            return None;
        }
    }
    let control = ControlFields::transfer(scatter_gather).word();
    let values = [
        source_parameters,
        destination_parameters,
        u32::try_from(source & 0xffff_ffff).ok()?,
        u32::try_from(source >> 32).ok()?,
        u32::try_from(destination & 0xffff_ffff).ok()?,
        u32::try_from(destination >> 32).ok()?,
        length,
        control,
    ];
    let mut plan = Vec::with_capacity(16);
    for (index, value) in values.into_iter().enumerate() {
        let register =
            0x400 + u16::try_from(index).ok().map(|step| step * 4)?;
        let address = model_channel_register(physical, channel, register)?;
        plan.push(u32::try_from(address - BRIDGE_BASE).ok()?);
        plan.push(value);
    }
    Some(plan)
}

/// Model of the channel status decode, in `plda_dma_status_t` field order.
fn model_status(word: u32) -> Vec<u32> {
    let bit = |offset: u32| u32::from(word & (1 << offset) != 0);
    let source_error = (word >> 8) & 0xf;
    let destination_error = (word >> 16) & 0xff;
    let descriptor_error = (word >> 24) & 0x3f;
    let errored = bit(3) != 0
        || bit(4) != 0
        || bit(7) != 0
        || source_error != 0
        || destination_error != 0
        || descriptor_error != 0;
    vec![
        word,
        bit(0),
        bit(1),
        bit(2),
        bit(3),
        bit(4),
        bit(6),
        bit(7),
        source_error,
        destination_error,
        descriptor_error,
        u32::from(errored),
    ]
}

/// The crate's channel status decode, in the same order.
fn status_fields(status: Status) -> Vec<u32> {
    vec![
        status.0,
        u32::from(status.reached_length()),
        u32::from(status.end_of_packet()),
        u32::from(status.end_of_chain()),
        u32::from(status.errored()),
        u32::from(status.over_transfer()),
        u32::from(status.stopped_by_user()),
        u32::from(status.incorrect_end()),
        status.source_error(),
        status.destination_error(),
        status.descriptor_error(),
        u32::from(status.has_error()),
    ]
}

/// Model of `plda_istatus_host_t`.
fn model_host_interrupts(word: u32) -> Vec<u32> {
    vec![
        word,
        word & 0xff,
        (word >> 8) & 0xff,
        (word >> 16) & 0xffff,
        word & 0xffff,
    ]
}

/// Model of `plda_bridge_ver_t`.
fn model_bridge_version(word: u32) -> Vec<u32> {
    vec![
        word,
        word & 0xfff,
        (word >> 12) & 0xfff,
        (word >> 24) & 0xf,
        u32::from(((word >> 12) & 0xfff) == 0x511),
    ]
}

/// Model of `pcie_basic_status_t`.
fn model_link_status(word: u32) -> Vec<u32> {
    let payload = (word >> 24) & 0xf;
    let read_request = (word >> 28) & 0xf;
    vec![
        word,
        word & 0xff,
        (word >> 8) & 0x3f,
        payload,
        read_request,
        128 << payload,
        128 << read_request,
    ]
}

/// Model of `msix_int_src_status_t`.
fn model_management_status(word: u32) -> Vec<u32> {
    vec![word, word & 0xff, (word >> 8) & 0xffff, (word >> 24) & 0xff]
}

/// Model of `plda_istatus_local_t`.
fn model_local_interrupts(word: u32) -> Vec<u32> {
    vec![
        word,
        word & 0xff,
        (word >> 8) & 0xff,
        (word >> 16) & 0xf,
        (word >> 20) & 0xf,
        (word >> 24) & 0xff,
    ]
}

/// Model of the bridge mapping window: aligned words of the 16 KiB PLDA
/// block starting at the bridge base.
fn model_window_offset(address: u64) -> Option<u32> {
    let offset = address.checked_sub(BRIDGE_BASE)?;
    if offset % 4 != 0 || offset > WINDOW_BYTES - 4 {
        return None;
    }
    u32::try_from(offset).ok()
}

fn channel_register_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    for (label, function, physical) in FUNCTIONS {
        for channel in 0..pcie::CHANNELS {
            for register in (0x400_u16..=0x428).step_by(4) {
                let encoded = match function.channel_register(channel, register)
                {
                    Ok(address) => accepted(&doubles(&[address])),
                    Err(_) => rejected(),
                };
                let model =
                    match model_channel_register(physical, channel, register) {
                        Some(address) => accepted(&doubles(&[address])),
                        None => rejected(),
                    };
                cases.push(case(
                    "channel-register",
                    format!(
                        "channel-register/{label}/channel-{channel}/register-{register:#06x}"
                    ),
                    encoded,
                    model,
                ));
            }
        }
        for (name, channel, register) in [
            ("channel-eight", 8_u8, 0x400_u16),
            ("channel-max", 255, 0x400),
            ("register-below-block", 0, 0x3fc),
            ("register-above-block", 0, 0x42c),
            ("register-unaligned", 0, 0x402),
        ] {
            let encoded = match function.channel_register(channel, register) {
                Ok(address) => accepted(&doubles(&[address])),
                Err(_) => rejected(),
            };
            let model = match model_channel_register(physical, channel, register)
            {
                Some(address) => accepted(&doubles(&[address])),
                None => rejected(),
            };
            cases.push(case(
                "channel-register",
                format!("channel-register/{label}/{name}"),
                encoded,
                model,
            ));
        }
    }
    cases
}

fn transfer_plan_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    for (function_label, function, physical) in FUNCTIONS {
        for channel in 0..pcie::CHANNELS {
            for (direction_label, direction, source_id, destination_id) in
                DIRECTIONS
            {
                for (
                    mode_label,
                    mode,
                    mode_type,
                    source_linear,
                    destination_linear,
                ) in SCATTER_GATHER
                {
                    let transfer = Transfer {
                        function,
                        channel,
                        direction,
                        source: SOURCE_OPERAND,
                        destination: DESTINATION_OPERAND,
                        length: OPERAND_LENGTH,
                        scatter_gather: mode,
                    };
                    let encoded = plan_record(transfer);
                    let source_parameters = model_parameters(
                        source_id.0, source_id.1, false, 0, false, 0,
                    )
                    .unwrap_or(0);
                    let destination_parameters = model_parameters(
                        destination_id.0,
                        destination_id.1,
                        false,
                        0,
                        false,
                        0,
                    )
                    .unwrap_or(0);
                    let model = match model_transfer(
                        physical,
                        channel,
                        source_parameters,
                        destination_parameters,
                        SOURCE_OPERAND,
                        DESTINATION_OPERAND,
                        OPERAND_LENGTH,
                        mode.map(|_| mode_type),
                        source_linear,
                        destination_linear,
                    ) {
                        Some(plan) => accepted(&words(&plan)),
                        None => rejected(),
                    };
                    cases.push(case(
                        "transfer-plan",
                        format!(
                            "transfer-plan/{function_label}/channel-{channel}/{direction_label}/{mode_label}"
                        ),
                        encoded,
                        model,
                    ));
                }
            }
        }
        for (name, source, destination, length, mode, mode_type, source_linear, destination_linear) in [
            (
                "zero-length",
                SOURCE_OPERAND,
                DESTINATION_OPERAND,
                0_u32,
                None,
                0_u8,
                true,
                true,
            ),
            (
                "source-past-mask",
                ADDRESS_LIMIT,
                DESTINATION_OPERAND,
                OPERAND_LENGTH,
                None,
                0,
                true,
                true,
            ),
            (
                "destination-extent-past-mask",
                SOURCE_OPERAND,
                ADDRESS_LIMIT - 32,
                OPERAND_LENGTH,
                None,
                0,
                true,
                true,
            ),
            (
                "descriptor-list-unaligned",
                SOURCE_OPERAND + 8,
                DESTINATION_OPERAND,
                OPERAND_LENGTH,
                Some(ScatterGather::Source),
                1,
                false,
                true,
            ),
        ] {
            let transfer = Transfer {
                function,
                channel: 0,
                direction: Direction::HostToDevice,
                source,
                destination,
                length,
                scatter_gather: mode,
            };
            let encoded = match transfer.writes() {
                Ok(_) => accepted(&words(&[1])),
                Err(_) => rejected(),
            };
            let model = match model_transfer(
                physical,
                0,
                0,
                4,
                source,
                destination,
                length,
                mode.map(|_| mode_type),
                source_linear,
                destination_linear,
            ) {
                Some(_) => accepted(&words(&[1])),
                None => rejected(),
            };
            cases.push(case(
                "transfer-plan",
                format!("transfer-plan/{function_label}/{name}"),
                encoded,
                model,
            ));
        }
        // The LENGTH register spans the whole 32-bit range the `SZ_4G` limit
        // `PLDA_DMA_LENGTH_MAX` declares, so every value it holds publishes.
        for length in TRANSFER_LENGTHS {
            let transfer = Transfer {
                function,
                channel: 0,
                direction: Direction::HostToDevice,
                source: SOURCE_OPERAND,
                destination: DESTINATION_OPERAND,
                length,
                scatter_gather: None,
            };
            let model = model_transfer(
                physical,
                0,
                0,
                4,
                SOURCE_OPERAND,
                DESTINATION_OPERAND,
                length,
                None,
                true,
                true,
            );
            cases.push(case(
                "transfer-plan",
                format!("transfer-plan/{function_label}/length-{length:#010x}"),
                plan_record(transfer),
                match model {
                    Some(plan) => accepted(&words(&plan)),
                    None => rejected(),
                },
            ));
        }
        // `npu_pdma_start_request` passes one mapped descriptor-list handle
        // as both source and destination under combined scatter/gather.
        for (direction_label, direction, source_id, destination_id) in DIRECTIONS
        {
            let transfer = Transfer::request(
                function,
                0,
                DESCRIPTOR_LIST,
                REQUEST_SIZE,
                direction,
            );
            let source_parameters =
                model_parameters(source_id.0, source_id.1, false, 0, false, 0)
                    .unwrap_or(0);
            let destination_parameters = model_parameters(
                destination_id.0,
                destination_id.1,
                false,
                0,
                false,
                0,
            )
            .unwrap_or(0);
            let model = model_transfer(
                physical,
                0,
                source_parameters,
                destination_parameters,
                DESCRIPTOR_LIST,
                DESCRIPTOR_LIST,
                REQUEST_SIZE,
                Some(3),
                false,
                false,
            );
            cases.push(case(
                "transfer-plan",
                format!(
                    "transfer-plan/{function_label}/start-request/{direction_label}"
                ),
                plan_record(transfer),
                match model {
                    Some(plan) => accepted(&words(&plan)),
                    None => rejected(),
                },
            ));
        }
    }
    cases
}

/// Record of the eight ordered writes a plan publishes, as offset and value
/// pairs, or the rejection record when the contract refuses the plan.
fn plan_record(transfer: Transfer) -> Vec<u8> {
    match transfer.writes() {
        Ok(writes) => {
            let mut plan = Vec::with_capacity(16);
            for write in writes {
                plan.push(
                    u32::try_from(write.bar0_offset.wrapping_sub(BRIDGE_BASE))
                        .unwrap_or(u32::MAX),
                );
                plan.push(write.value);
            }
            accepted(&words(&plan))
        }
        Err(_) => rejected(),
    }
}

fn parameter_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    let record = |encoded: Result<u32, ()>, model: Option<u32>| {
        (
            match encoded {
                Ok(word) => accepted(&words(&[word])),
                Err(()) => rejected(),
            },
            match model {
                Some(word) => accepted(&words(&[word])),
                None => rejected(),
            },
        )
    };
    for (interface_label, interface, interface_id) in INTERFACES {
        for (tlp_label, tlp_type, tlp_id) in TLP_TYPES {
            let parameters = Parameters {
                interface,
                tlp_type,
                translation_request_no_write: false,
                attributes: 0,
                ecrc_forward: false,
                traffic_class: 0,
            };
            let (encoded, model) = record(
                parameters.encode().map_err(|_| ()),
                model_parameters(interface_id, tlp_id, false, 0, false, 0),
            );
            cases.push(case(
                "parameters",
                format!("parameters/{interface_label}/{tlp_label}"),
                encoded,
                model,
            ));
        }
    }
    for attributes in 0..=8_u8 {
        let parameters = Parameters {
            interface: Interface::Pcie,
            tlp_type: pcie::TlpType::Memory,
            translation_request_no_write: false,
            attributes,
            ecrc_forward: false,
            traffic_class: 0,
        };
        let (encoded, model) = record(
            parameters.encode().map_err(|_| ()),
            model_parameters(0, 0, false, attributes, false, 0),
        );
        cases.push(case(
            "parameters",
            format!("parameters/attributes-{attributes}"),
            encoded,
            model,
        ));
    }
    for traffic_class in 0..=8_u8 {
        let parameters = Parameters {
            interface: Interface::Pcie,
            tlp_type: pcie::TlpType::Memory,
            translation_request_no_write: false,
            attributes: 0,
            ecrc_forward: false,
            traffic_class,
        };
        let (encoded, model) = record(
            parameters.encode().map_err(|_| ()),
            model_parameters(0, 0, false, 0, false, traffic_class),
        );
        cases.push(case(
            "parameters",
            format!("parameters/traffic-class-{traffic_class}"),
            encoded,
            model,
        ));
    }
    for no_write in [false, true] {
        let parameters = Parameters {
            interface: Interface::Pcie,
            tlp_type: pcie::TlpType::TranslationRequest,
            translation_request_no_write: no_write,
            attributes: 0,
            ecrc_forward: false,
            traffic_class: 0,
        };
        let (encoded, model) = record(
            parameters.encode().map_err(|_| ()),
            model_parameters(0, 3, no_write, 0, false, 0),
        );
        cases.push(case(
            "parameters",
            format!("parameters/no-write-{no_write}"),
            encoded,
            model,
        ));
    }
    for ecrc_forward in [false, true] {
        let parameters = Parameters {
            interface: Interface::Pcie,
            tlp_type: pcie::TlpType::Memory,
            translation_request_no_write: false,
            attributes: 0,
            ecrc_forward,
            traffic_class: 0,
        };
        let (encoded, model) = record(
            parameters.encode().map_err(|_| ()),
            model_parameters(0, 0, false, 0, ecrc_forward, 0),
        );
        cases.push(case(
            "parameters",
            format!("parameters/ecrc-forward-{ecrc_forward}"),
            encoded,
            model,
        ));
    }
    cases
}

#[allow(clippy::too_many_arguments)]
fn descriptor_case(
    name: String,
    request_status: bool,
    descriptor_type: u8,
    interrupt_condition: u8,
    length: u32,
    stop_condition: u8,
    next_ready: bool,
    next_address: u64,
    source: u64,
    destination: u64,
) -> Case {
    let descriptor = Descriptor {
        request_status,
        descriptor_type,
        interrupt_condition,
        length,
        stop_condition,
        next_ready,
        next_address,
        source,
        destination,
    };
    let encoded = match descriptor.encode() {
        Ok(bytes) => accepted(&bytes),
        Err(_) => rejected(),
    };
    let model = match model_descriptor(
        request_status,
        descriptor_type,
        interrupt_condition,
        length,
        stop_condition,
        next_ready,
        next_address,
        source,
        destination,
    ) {
        Some(bytes) => accepted(&bytes),
        None => rejected(),
    };
    case("descriptor", name, encoded, model)
}

fn descriptor_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    for descriptor_type in 0..8_u8 {
        for interrupt_condition in 0..16_u8 {
            cases.push(descriptor_case(
                format!(
                    "descriptor/type-{descriptor_type}/irq-{interrupt_condition}"
                ),
                false,
                descriptor_type,
                interrupt_condition,
                OPERAND_LENGTH,
                0,
                false,
                NEXT_OPERAND,
                SOURCE_OPERAND,
                DESTINATION_OPERAND,
            ));
        }
    }
    for descriptor_type in 0..8_u8 {
        for stop_condition in 0..16_u8 {
            cases.push(descriptor_case(
                format!(
                    "descriptor/type-{descriptor_type}/stop-{stop_condition}"
                ),
                false,
                descriptor_type,
                0,
                OPERAND_LENGTH,
                stop_condition,
                false,
                NEXT_OPERAND,
                SOURCE_OPERAND,
                DESTINATION_OPERAND,
            ));
        }
    }
    for interrupt_condition in 0..16_u8 {
        for stop_condition in 0..16_u8 {
            cases.push(descriptor_case(
                format!(
                    "descriptor/irq-{interrupt_condition}/stop-{stop_condition}"
                ),
                false,
                0,
                interrupt_condition,
                OPERAND_LENGTH,
                stop_condition,
                false,
                NEXT_OPERAND,
                SOURCE_OPERAND,
                DESTINATION_OPERAND,
            ));
        }
    }
    for next_ready in [false, true] {
        for request_status in [false, true] {
            for descriptor_type in 0..8_u8 {
                cases.push(descriptor_case(
                    format!(
                        "descriptor/ready-{next_ready}/status-{request_status}/type-{descriptor_type}"
                    ),
                    request_status,
                    descriptor_type,
                    0,
                    OPERAND_LENGTH,
                    0,
                    next_ready,
                    NEXT_OPERAND,
                    SOURCE_OPERAND,
                    DESTINATION_OPERAND,
                ));
            }
        }
    }
    for length in [
        1_u32,
        2,
        31,
        32,
        0xfff,
        0xffff,
        0x10_0000,
        0xff_fff0,
        0xff_ffff,
        0x100_0000,
    ] {
        cases.push(descriptor_case(
            format!("descriptor/length-{length:#010x}"),
            false,
            0,
            0,
            length,
            0,
            false,
            NEXT_OPERAND,
            SOURCE_OPERAND,
            DESTINATION_OPERAND,
        ));
    }
    for (name, next_address, source, destination) in [
        ("next-address-zero", 0_u64, SOURCE_OPERAND, DESTINATION_OPERAND),
        ("next-address-minimum", 32, SOURCE_OPERAND, DESTINATION_OPERAND),
        (
            "next-address-maximum",
            ADDRESS_LIMIT - 32,
            SOURCE_OPERAND,
            DESTINATION_OPERAND,
        ),
        (
            "source-extent-maximum",
            NEXT_OPERAND,
            ADDRESS_LIMIT - u64::from(OPERAND_LENGTH),
            DESTINATION_OPERAND,
        ),
        (
            "destination-extent-maximum",
            NEXT_OPERAND,
            SOURCE_OPERAND,
            ADDRESS_LIMIT - u64::from(OPERAND_LENGTH),
        ),
        ("operands-zero", NEXT_OPERAND, 0, 0),
    ] {
        cases.push(descriptor_case(
            format!("descriptor/{name}"),
            false,
            0,
            0,
            OPERAND_LENGTH,
            0,
            false,
            next_address,
            source,
            destination,
        ));
    }
    for (
        name,
        descriptor_type,
        interrupt_condition,
        length,
        stop_condition,
        next_address,
        source,
        destination,
    ) in [
        (
            "length-zero",
            0_u8,
            0_u8,
            0_u32,
            0_u8,
            NEXT_OPERAND,
            SOURCE_OPERAND,
            DESTINATION_OPERAND,
        ),
        (
            "length-past-page",
            0,
            0,
            0x100_0001,
            0,
            NEXT_OPERAND,
            SOURCE_OPERAND,
            DESTINATION_OPERAND,
        ),
        (
            "next-address-unaligned",
            0,
            0,
            OPERAND_LENGTH,
            0,
            NEXT_OPERAND + 16,
            SOURCE_OPERAND,
            DESTINATION_OPERAND,
        ),
        (
            "next-address-past-mask",
            0,
            0,
            OPERAND_LENGTH,
            0,
            ADDRESS_LIMIT,
            SOURCE_OPERAND,
            DESTINATION_OPERAND,
        ),
        (
            "source-past-mask",
            0,
            0,
            OPERAND_LENGTH,
            0,
            NEXT_OPERAND,
            ADDRESS_LIMIT,
            DESTINATION_OPERAND,
        ),
        (
            "destination-extent-past-mask",
            0,
            0,
            OPERAND_LENGTH,
            0,
            NEXT_OPERAND,
            SOURCE_OPERAND,
            ADDRESS_LIMIT - 32,
        ),
        (
            "type-eight",
            8,
            0,
            OPERAND_LENGTH,
            0,
            NEXT_OPERAND,
            SOURCE_OPERAND,
            DESTINATION_OPERAND,
        ),
        (
            "irq-sixteen",
            0,
            16,
            OPERAND_LENGTH,
            0,
            NEXT_OPERAND,
            SOURCE_OPERAND,
            DESTINATION_OPERAND,
        ),
        (
            "stop-sixteen",
            0,
            0,
            OPERAND_LENGTH,
            16,
            NEXT_OPERAND,
            SOURCE_OPERAND,
            DESTINATION_OPERAND,
        ),
    ] {
        cases.push(descriptor_case(
            format!("descriptor/{name}"),
            false,
            descriptor_type,
            interrupt_condition,
            length,
            stop_condition,
            false,
            next_address,
            source,
            destination,
        ));
    }
    cases
}

/// Translate a crate control value into the driver's field names.
fn control_fields(control: Control, scatter_gather_type: u8) -> ControlFields {
    let flag = |present: bool, position: u8| {
        if present {
            1_u8 << position
        } else {
            0
        }
    };
    ControlFields {
        start: control.start,
        pause: control.pause,
        scatter_gather_enabled: control.scatter_gather.is_some(),
        stop_condition: flag(control.stop_when_length, 1)
            | flag(control.enable_end_of_packet, 2)
            | flag(control.stop_when_error, 3),
        interrupt_condition: flag(control.irq_when_end, 0)
            | flag(control.irq_when_error, 1)
            | flag(control.irq_when_end_of_packet, 2),
        interrupt_interface: flag(control.irq_to_local, 0)
            | flag(control.irq_to_host, 1),
        descriptor_updated: control.descriptor_updated,
        scatter_gather_type,
        descriptor_interface: 0,
        second_descriptor_interface: 0,
    }
}

fn control_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    let base = Control {
        start: false,
        pause: false,
        stop_when_length: false,
        enable_end_of_packet: false,
        stop_when_error: false,
        irq_when_end: false,
        irq_when_error: false,
        irq_when_end_of_packet: false,
        irq_to_local: false,
        irq_to_host: false,
        descriptor_updated: false,
        scatter_gather: None,
        descriptor_interface: DescriptorInterface::Pcie,
        second_descriptor_interface: DescriptorInterface::Pcie,
    };
    let names = [
        "start",
        "pause",
        "stop-when-length",
        "enable-end-of-packet",
        "stop-when-error",
        "irq-when-end",
        "irq-when-error",
        "irq-when-end-of-packet",
        "irq-to-local",
        "irq-to-host",
        "descriptor-updated",
    ];
    let apply = |mut control: Control, index: usize, value: bool| {
        match index {
            0 => control.start = value,
            1 => control.pause = value,
            2 => control.stop_when_length = value,
            3 => control.enable_end_of_packet = value,
            4 => control.stop_when_error = value,
            5 => control.irq_when_end = value,
            6 => control.irq_when_error = value,
            7 => control.irq_when_end_of_packet = value,
            8 => control.irq_to_local = value,
            9 => control.irq_to_host = value,
            _ => control.descriptor_updated = value,
        }
        control
    };
    let all = {
        let mut control = base;
        for index in 0..names.len() {
            control = apply(control, index, true);
        }
        control
    };
    for (index, name) in names.into_iter().enumerate() {
        let control = apply(base, index, true);
        cases.push(case(
            "control-word",
            format!("control-word/only-{name}"),
            accepted(&words(&[control.encode()])),
            accepted(&words(&[control_fields(control, 0).word()])),
        ));
        let control = apply(all, index, false);
        cases.push(case(
            "control-word",
            format!("control-word/without-{name}"),
            accepted(&words(&[control.encode()])),
            accepted(&words(&[control_fields(control, 0).word()])),
        ));
    }
    for (name, control) in [("all-clear", base), ("all-set", all)] {
        cases.push(case(
            "control-word",
            format!("control-word/{name}"),
            accepted(&words(&[control.encode()])),
            accepted(&words(&[control_fields(control, 0).word()])),
        ));
    }
    for (mode_label, mode, mode_type, _, _) in SCATTER_GATHER {
        for (first_label, first, first_id) in DESCRIPTOR_INTERFACES {
            for (second_label, second, second_id) in DESCRIPTOR_INTERFACES {
                let mut control = Control::transfer(mode);
                control.descriptor_interface = first;
                control.second_descriptor_interface = second;
                let mut model = ControlFields::transfer(
                    mode.map(|_| mode_type),
                );
                model.descriptor_interface = first_id;
                model.second_descriptor_interface = second_id;
                cases.push(case(
                    "control-word",
                    format!(
                        "control-word/{mode_label}/descriptor-{first_label}/second-{second_label}"
                    ),
                    accepted(&words(&[control.encode()])),
                    accepted(&words(&[model.word()])),
                ));
            }
        }
    }
    for (mode_label, mode, mode_type, _, _) in SCATTER_GATHER {
        cases.push(case(
            "control-word",
            format!("control-word/transfer-policy/{mode_label}"),
            accepted(&words(&[Control::transfer(mode).encode()])),
            accepted(&words(&[
                ControlFields::transfer(mode.map(|_| mode_type)).word()
            ])),
        ));
    }
    cases
}

fn interrupt_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    for (label, function, physical) in FUNCTIONS {
        let mask_address = if physical {
            BRIDGE_BASE + 0x188
        } else {
            BRIDGE_BASE + 0x3188
        };
        let status_address = if physical {
            BRIDGE_BASE + 0x18c
        } else {
            BRIDGE_BASE + 0x318c
        };
        for channel in 0..pcie::CHANNELS {
            for end_enabled in [false, true] {
                for error_enabled in [false, true] {
                    for snapshot in INTERRUPT_SNAPSHOTS {
                        let encoded = match pcie::interrupt_mask(
                            function,
                            channel,
                            snapshot,
                            end_enabled,
                            error_enabled,
                        ) {
                            Ok(write) => register_record(
                                write.bar0_offset,
                                write.value,
                            ),
                            Err(_) => rejected(),
                        };
                        let end = 1_u32 << channel;
                        let error = 1_u32 << (channel + 8);
                        let value = (snapshot & !(end | error))
                            | if end_enabled { end } else { 0 }
                            | if error_enabled { error } else { 0 };
                        let model = register_record(mask_address, value);
                        cases.push(case(
                            "interrupt-mask",
                            format!(
                                "interrupt-mask/{label}/channel-{channel}/end-{end_enabled}/error-{error_enabled}/snapshot-{snapshot:#010x}"
                            ),
                            encoded,
                            model,
                        ));
                    }
                }
            }
            for snapshot in INTERRUPT_SNAPSHOTS {
                let encoded =
                    match pcie::acknowledge(function, channel, snapshot) {
                        Ok(write) => {
                            register_record(write.bar0_offset, write.value)
                        }
                        Err(_) => rejected(),
                    };
                let mask = (1_u32 << channel) | (1_u32 << (channel + 8));
                let model = register_record(status_address, snapshot & mask);
                cases.push(case(
                    "interrupt-acknowledge",
                    format!(
                        "interrupt-acknowledge/{label}/channel-{channel}/snapshot-{snapshot:#010x}"
                    ),
                    encoded,
                    model,
                ));
            }
        }
        let encoded = match pcie::interrupt_mask(
            function,
            pcie::CHANNELS,
            0,
            true,
            true,
        ) {
            Ok(write) => register_record(write.bar0_offset, write.value),
            Err(_) => rejected(),
        };
        cases.push(case(
            "interrupt-mask",
            format!("interrupt-mask/{label}/channel-eight"),
            encoded,
            rejected(),
        ));
        let encoded = match pcie::acknowledge(function, pcie::CHANNELS, 0) {
            Ok(write) => register_record(write.bar0_offset, write.value),
            Err(_) => rejected(),
        };
        cases.push(case(
            "interrupt-acknowledge",
            format!("interrupt-acknowledge/{label}/channel-eight"),
            encoded,
            rejected(),
        ));
    }
    cases
}

fn status_decode_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    let mut host_words: Vec<(String, u32)> = (0..32)
        .map(|bit| (format!("bit-{bit}"), 1_u32 << bit))
        .collect();
    host_words.extend(
        WORD_PATTERNS
            .into_iter()
            .map(|word| (format!("pattern-{word:#010x}"), word)),
    );
    for (label, word) in host_words {
        cases.push(case(
            "host-status",
            format!("host-status/{label}"),
            accepted(&words(&{
                let decoded = HostInterrupts(word);
                vec![
                    word,
                    decoded.dma_end(),
                    decoded.dma_error(),
                    decoded.local_requests(),
                    decoded.dma_requests(),
                ]
            })),
            accepted(&words(&model_host_interrupts(word))),
        ));
        cases.push(case(
            "local-status",
            format!("local-status/{label}"),
            accepted(&words(&{
                let decoded = LocalInterrupts(word);
                vec![
                    word,
                    decoded.dma_end(),
                    decoded.dma_error(),
                    decoded.axi_translation_events(),
                    decoded.pcie_translation_events(),
                    decoded.power_message_interrupts(),
                ]
            })),
            accepted(&words(&model_local_interrupts(word))),
        ));
    }
    let mut channel_words: Vec<(String, u32)> = (0..32)
        .map(|bit| (format!("bit-{bit}"), 1_u32 << bit))
        .collect();
    channel_words.extend(
        (0..16_u32).map(|code| (format!("source-error-{code}"), code << 8)),
    );
    channel_words.extend(
        (0..256_u32)
            .map(|code| (format!("destination-error-{code}"), code << 16)),
    );
    channel_words.extend(
        (0..64_u32).map(|code| (format!("descriptor-error-{code}"), code << 24)),
    );
    channel_words.extend(
        STATUS_PATTERNS
            .into_iter()
            .map(|word| (format!("pattern-{word:#010x}"), word)),
    );
    for (label, word) in channel_words {
        cases.push(case(
            "dma-status",
            format!("dma-status/{label}"),
            accepted(&words(&status_fields(Status(word)))),
            accepted(&words(&model_status(word))),
        ));
    }
    cases
}

fn management_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    for index in 0..16_u8 {
        for snapshot in DOORBELL_SNAPSHOTS {
            let encoded = match pcie::acknowledge_management(index, snapshot) {
                Ok(write) => register_record(write.bar0_offset, write.value),
                Err(_) => rejected(),
            };
            let model = register_record(
                BRIDGE_BASE + 0x2_2010,
                snapshot & field(1, u32::from(index) + 8, 1).try_into().unwrap_or(0),
            );
            cases.push(case(
                "management-doorbell",
                format!(
                    "management-doorbell/index-{index}/snapshot-{snapshot:#010x}"
                ),
                encoded,
                model,
            ));
        }
    }
    let encoded = match pcie::acknowledge_management(16, 0xffff_ffff) {
        Ok(write) => register_record(write.bar0_offset, write.value),
        Err(_) => rejected(),
    };
    cases.push(case(
        "management-doorbell",
        "management-doorbell/index-sixteen".to_string(),
        encoded,
        rejected(),
    ));
    cases
}

/// Sweep a decode over every single bit and every named pattern.
fn decode_words() -> Vec<(String, u32)> {
    let mut words: Vec<(String, u32)> = (0..32)
        .map(|bit| (format!("bit-{bit}"), 1_u32 << bit))
        .collect();
    words.extend(
        WORD_PATTERNS
            .into_iter()
            .map(|word| (format!("pattern-{word:#010x}"), word)),
    );
    words
}

/// Bridge version decode cases, including the word a bridge carrying the
/// declared product identity and eight DMA engines returns.
fn bridge_identity_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    let mut inputs = decode_words();
    inputs.push(("rngd-bridge".to_string(), 0x0851_1001));
    for (label, word) in inputs {
        let decoded = BridgeVersion(word);
        cases.push(case(
            "bridge-identity",
            format!("bridge-identity/{label}"),
            accepted(&words(&[
                word,
                decoded.version(),
                decoded.product_id(),
                decoded.dma_channels(),
                u32::from(decoded.recognized()),
            ])),
            accepted(&words(&model_bridge_version(word))),
        ));
    }
    cases
}

/// PCIe link status decode cases.
fn link_status_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    for (label, word) in decode_words() {
        let decoded = LinkStatus(word);
        cases.push(case(
            "link-status",
            format!("link-status/{label}"),
            accepted(&words(&[
                word,
                decoded.link_width(),
                decoded.link_speed(),
                decoded.max_payload(),
                decoded.max_read_request(),
                decoded.payload_bytes(),
                decoded.read_request_bytes(),
            ])),
            accepted(&words(&model_link_status(word))),
        ));
    }
    cases
}

/// MSI-X source status decode cases, which separate the processing-element
/// half of the word from the management doorbell half.
fn management_status_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    for (label, word) in decode_words() {
        let decoded = ManagementStatus(word);
        cases.push(case(
            "msix-source",
            format!("msix-source/{label}"),
            accepted(&words(&[
                word,
                decoded.processing_element_sources(),
                decoded.doorbell_sources(),
                decoded.reserved(),
            ])),
            accepted(&words(&model_management_status(word))),
        ));
    }
    cases
}

/// Processing-element acknowledgement cases over bits 0-7 of the MSI-X
/// source word, the half the management doorbell acknowledgement preserves.
fn processing_element_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    for element in 0..pcie::PROCESSING_ELEMENT_SOURCES {
        for snapshot in DOORBELL_SNAPSHOTS {
            let encoded =
                match pcie::acknowledge_processing_element(element, snapshot) {
                    Ok(write) => register_record(write.bar0_offset, write.value),
                    Err(_) => rejected(),
                };
            let model = register_record(
                BRIDGE_BASE + 0x2_2010,
                snapshot
                    & u32::try_from(field(1, u32::from(element), 1))
                        .unwrap_or(0),
            );
            cases.push(case(
                "pe-doorbell",
                format!(
                    "pe-doorbell/element-{element}/snapshot-{snapshot:#010x}"
                ),
                encoded,
                model,
            ));
        }
    }
    let encoded = match pcie::acknowledge_processing_element(
        pcie::PROCESSING_ELEMENT_SOURCES,
        0xffff_ffff,
    ) {
        Ok(write) => register_record(write.bar0_offset, write.value),
        Err(_) => rejected(),
    };
    cases.push(case(
        "pe-doorbell",
        "pe-doorbell/element-eight".to_string(),
        encoded,
        rejected(),
    ));
    cases
}

fn window_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    let mut addresses: Vec<(String, u64)> = Vec::new();
    for (label, function, _) in FUNCTIONS {
        for channel in 0..pcie::CHANNELS {
            for register in (0x400_u16..=0x428).step_by(4) {
                if let Ok(address) = function.channel_register(channel, register)
                {
                    addresses.push((
                        format!(
                            "{label}/channel-{channel}/register-{register:#06x}"
                        ),
                        address,
                    ));
                }
            }
        }
        addresses.push((
            format!("{label}/host-status"),
            function.host_interrupt_status(),
        ));
        addresses.push((
            format!("{label}/host-mask"),
            function.host_interrupt_mask(),
        ));
        addresses.push((
            format!("{label}/local-status"),
            function.local_interrupt_status(),
        ));
        addresses.push((
            format!("{label}/local-mask"),
            function.local_interrupt_mask(),
        ));
        addresses.push((format!("{label}/msi-address"), function.msi_address()));
        addresses.push((format!("{label}/msi-status"), function.msi_status()));
        addresses.push((
            format!("{label}/power-status"),
            function.power_status(),
        ));
    }
    for (name, offset) in PLDA_REGISTERS {
        addresses.push((format!("plda/{name}"), BRIDGE_BASE + offset));
    }
    addresses.push((
        "management-status".to_string(),
        pcie::MANAGEMENT_SOURCE_STATUS,
    ));
    addresses.push((
        "management-clear".to_string(),
        pcie::MANAGEMENT_SOURCE_CLEAR,
    ));
    for (name, address) in [
        ("bridge-base", BRIDGE_BASE),
        ("window-last-word", BRIDGE_BASE + WINDOW_BYTES - 4),
        ("window-first-word-past", BRIDGE_BASE + WINDOW_BYTES),
        ("window-unaligned-past", BRIDGE_BASE + WINDOW_BYTES - 2),
        ("below-bridge", BRIDGE_BASE - 4),
        ("unaligned", BRIDGE_BASE + 2),
        ("zero", 0),
        ("maximum", u64::MAX),
    ] {
        addresses.push((name.to_string(), address));
    }
    for (name, address) in addresses {
        let encoded = match pcie_mapping::window_offset(address) {
            Ok(offset) => match u32::try_from(offset) {
                Ok(offset) => accepted(&words(&[offset])),
                Err(_) => rejected(),
            },
            Err(_) => rejected(),
        };
        let model = match model_window_offset(address) {
            Some(offset) => accepted(&words(&[offset])),
            None => rejected(),
        };
        cases.push(case("bar-window", format!("bar-window/{name}"), encoded, model));
    }
    cases
}

/// Exercise the owned BAR mmap transport over a private sparse file that
/// stands in for BAR0. Reservation, publication, readback, stop request and
/// acknowledgement answer from that shared-memory device model.
fn bar_mmap_cases() -> Result<Vec<Case>, Box<dyn Error>> {
    let mut cases = Vec::new();
    let path = std::env::temp_dir()
        .join(format!("rngd-pcie-transport-{}.bar0", std::process::id()));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)?;
    file.set_len(BRIDGE_BASE + WINDOW_BYTES)?;
    let view = file.try_clone()?;
    std::fs::remove_file(&path)?;
    // SAFETY: the mapping covers a private file this probe owns and unlinks,
    // so it reaches no device register, channel or interrupt vector.
    let mut bridge = unsafe { Bridge::map(file, RESERVED_CHANNELS) }?;
    let peek = |address: u64| -> Result<u32, Box<dyn Error>> {
        let mut bytes = [0_u8; 4];
        view.read_exact_at(&mut bytes, address)?;
        Ok(u32::from_le_bytes(bytes))
    };
    let poke = |address: u64, value: u32| -> Result<(), Box<dyn Error>> {
        view.write_all_at(&value.to_le_bytes(), address)?;
        Ok(())
    };
    let reserved = |channel: u8| RESERVED_CHANNELS & (1 << channel) != 0;
    let register = |channel: u8, offset: u16| -> u64 {
        BRIDGE_BASE + u64::from(offset) + u64::from(channel) * 0x40
    };
    for channel in 0..pcie::CHANNELS {
        cases.push(case(
            "bar-mmap",
            format!("bar-mmap/reservation/channel-{channel}"),
            accepted(&words(&[u32::from(bridge.running(channel).is_ok())])),
            accepted(&words(&[u32::from(reserved(channel))])),
        ));
    }
    let plan = |channel: u8| Transfer {
        function: Function::Physical,
        channel,
        direction: Direction::HostToDevice,
        source: SOURCE_OPERAND,
        destination: DESTINATION_OPERAND,
        length: OPERAND_LENGTH,
        scatter_gather: None,
    };
    for channel in 0..pcie::CHANNELS {
        if reserved(channel) {
            continue;
        }
        // SAFETY: the plan addresses the private file model, so no device
        // buffer or channel takes part.
        let started = unsafe { bridge.start(plan(channel)) };
        cases.push(case(
            "bar-mmap",
            format!("bar-mmap/unreserved-start/channel-{channel}"),
            match started {
                Ok(value) => accepted(&words(&[u32::from(value)])),
                Err(_) => rejected(),
            },
            rejected(),
        ));
    }
    for channel in 0..pcie::CHANNELS {
        if !reserved(channel) {
            continue;
        }
        for offset in (0x400_u16..=0x428).step_by(4) {
            poke(register(channel, offset), 0)?;
        }
        // SAFETY: the plan addresses the private file model, so no device
        // buffer or channel takes part.
        let started = unsafe { bridge.start(plan(channel)) }?;
        let mut observed = vec![u32::from(started)];
        for index in 0..8_u16 {
            let offset = 0x400 + index * 4;
            observed.push(u32::try_from(u64::from(offset) + u64::from(channel) * 0x40).unwrap_or(u32::MAX));
            observed.push(peek(register(channel, offset))?);
        }
        let mut model = vec![1_u32];
        model.extend(
            model_transfer(
                true,
                channel,
                0,
                4,
                SOURCE_OPERAND,
                DESTINATION_OPERAND,
                OPERAND_LENGTH,
                None,
                true,
                true,
            )
            .ok_or("the model accepts the published plan")?,
        );
        cases.push(case(
            "bar-mmap",
            format!("bar-mmap/publication/channel-{channel}"),
            accepted(&words(&observed)),
            accepted(&words(&model)),
        ));
        let sentinel = 0x5a5a_0000 | u32::from(channel);
        poke(register(channel, 0x400), sentinel)?;
        // SAFETY: the same private file model answers this republication.
        let repeated = unsafe { bridge.start(plan(channel)) }?;
        cases.push(case(
            "bar-mmap",
            format!("bar-mmap/busy-start/channel-{channel}"),
            accepted(&words(&[
                u32::from(repeated),
                peek(register(channel, 0x400))?,
            ])),
            accepted(&words(&[0, sentinel])),
        ));
        for pattern in [0x0000_0001_u32, 0x0000_0088, 0x3fff_0f9f, 0xffff_ffff]
        {
            poke(register(channel, 0x420), pattern)?;
            cases.push(case(
                "bar-mmap",
                format!("bar-mmap/status/channel-{channel}/{pattern:#010x}"),
                accepted(&words(&status_fields(bridge.status(channel)?))),
                accepted(&words(&model_status(pattern))),
            ));
        }
        let length = 0x0000_1000 * (u32::from(channel) + 1);
        poke(register(channel, 0x424), length)?;
        cases.push(case(
            "bar-mmap",
            format!("bar-mmap/processed-length/channel-{channel}"),
            accepted(&words(&[bridge.processed_length(channel)?])),
            accepted(&words(&[length])),
        ));
        for pattern in [0x0000_ffff_u32, 0xffff_ffff] {
            poke(BRIDGE_BASE + 0x18c, pattern)?;
            let returned = bridge.acknowledge(channel)?;
            let stored = peek(BRIDGE_BASE + 0x18c)?;
            let mask = (1_u32 << channel) | (1_u32 << (channel + 8));
            cases.push(case(
                "bar-mmap",
                format!(
                    "bar-mmap/acknowledge/channel-{channel}/{pattern:#010x}"
                ),
                accepted(&words(&[returned, stored])),
                accepted(&words(&[pattern & mask, pattern & mask])),
            ));
        }
        poke(register(channel, 0x41c), 0x0000_23a1)?;
        bridge.request_stop(channel)?;
        let after_stop = peek(register(channel, 0x41c))?;
        bridge.request_stop(channel)?;
        let after_repeat = peek(register(channel, 0x41c))?;
        cases.push(case(
            "bar-mmap",
            format!("bar-mmap/request-stop/channel-{channel}"),
            accepted(&words(&[after_stop, after_repeat])),
            accepted(&words(&[0x0000_23a1 & !1_u32, 0x0000_23a1 & !1_u32])),
        ));
    }
    for pattern in [0x0851_1001_u32, 0xffff_ffff] {
        poke(BRIDGE_BASE, pattern)?;
        let decoded = bridge.identity()?;
        cases.push(case(
            "bar-mmap",
            format!("bar-mmap/identity/{pattern:#010x}"),
            accepted(&words(&[
                decoded.0,
                decoded.version(),
                decoded.product_id(),
                decoded.dma_channels(),
                u32::from(decoded.recognized()),
            ])),
            accepted(&words(&model_bridge_version(pattern))),
        ));
    }
    for pattern in [0x3200_0510_u32, 0xffff_ffff] {
        poke(BRIDGE_BASE + 0x18, pattern)?;
        let decoded = bridge.link()?;
        cases.push(case(
            "bar-mmap",
            format!("bar-mmap/link-status/{pattern:#010x}"),
            accepted(&words(&[
                decoded.0,
                decoded.link_width(),
                decoded.link_speed(),
                decoded.max_payload(),
                decoded.max_read_request(),
                decoded.payload_bytes(),
                decoded.read_request_bytes(),
            ])),
            accepted(&words(&model_link_status(pattern))),
        ));
    }
    let virtual_plan = Transfer {
        function: Function::Virtual,
        channel: 0,
        direction: Direction::HostToDevice,
        source: SOURCE_OPERAND,
        destination: DESTINATION_OPERAND,
        length: OPERAND_LENGTH,
        scatter_gather: None,
    };
    // SAFETY: the private file model answers this rejected publication.
    let started = unsafe { bridge.start(virtual_plan) };
    cases.push(case(
        "bar-mmap",
        "bar-mmap/virtual-plan-on-physical-mapping".to_string(),
        match started {
            Ok(value) => accepted(&words(&[u32::from(value)])),
            Err(_) => rejected(),
        },
        rejected(),
    ));
    Ok(cases)
}

fn open(
    chip: u8,
    boot: &[u8],
    firmware: &[u8],
) -> Result<Session, Box<dyn Error>> {
    let mut last = None;
    for attempt in 0..REOPEN_ATTEMPTS {
        match Session::open(chip, boot, firmware, Duration::from_secs(5)) {
            Ok(session) => return Ok(session),
            Err(error) => {
                eprintln!("chip {chip} reopen attempt {attempt}: {error}");
                last = Some(error);
                sleep(REOPEN_PAUSE);
            }
        }
    }
    Err(last.map_or_else(|| "no reopen attempt ran".into(), Box::<dyn Error>::from))
}

/// Tensor DMA task that copies one batch of records inside the probe window.
fn transport_task(rows: u16) -> Result<[u8; 512], Box<dyn Error>> {
    let descriptor = TensorDma {
        source: SOURCE,
        destination: DESTINATION,
        source_limits: [rows, 1, 1, 1, 1, 1, 1, 1],
        source_strides: [32, 0, 0, 0, 0, 0, 0, 0],
        destination_limits: [rows, 1, 1, 1, 1, 1, 1, 1],
        destination_strides: [32, 0, 0, 0, 0, 0, 0, 0],
    }
    .encode()?;
    Ok(task::dma_descriptor_task(&descriptor)?)
}

/// Carry one batch of records through the host PCIe DMA path into the probe's
/// DRAM window and back through the device Tensor DMA engine. A launch error
/// answers as an error value, so the caller drops the session and reopens
/// before the batch travels again.
fn transport(
    session: &mut Session,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let rows = u16::try_from(payload.len() / ROW)
        .map_err(|error| format!("batch row count: {error}"))?;
    let code = transport_task(rows).map_err(|error| error.to_string())?;
    let cleared = vec![CLEARED; payload.len()];
    let mut output = vec![0_u8; payload.len()];
    // SAFETY: the task copies inside the probe's own DRAM window, and the
    // session owns both the upload and the readback.
    unsafe {
        session.execute_task(
            &code,
            &[(SOURCE, payload), (DESTINATION, &cleared)],
            DESTINATION,
            &mut output,
        )
    }
    .map_err(|error| error.to_string())?;
    Ok(output)
}

/// Deliver one batch and print one JSON line per case. A task the controller
/// holds leaves the queue occupied, so a launch error drops the session,
/// reopens with bounded retries and carries the batch once more. The session
/// the caller continues with comes back from this call.
#[allow(clippy::too_many_arguments)]
fn deliver(
    mut session: Session,
    chip: u8,
    boot: &[u8],
    firmware: &[u8],
    batch: &[&Case],
    payload: &[u8],
    index: u32,
    failures: &mut u32,
) -> Result<Session, Box<dyn Error>> {
    if batch.is_empty() {
        return Ok(session);
    }
    let mut outcome = transport(&mut session, payload);
    if let Err(error) = &outcome {
        eprintln!("batch {index} launch: {error}");
        drop(session);
        sleep(SETTLE_PAUSE);
        session = open(chip, boot, firmware)?;
        outcome = transport(&mut session, payload);
    }
    if let Err(error) = &outcome {
        eprintln!("batch {index} relaunch: {error}");
        drop(session);
        sleep(SETTLE_PAUSE);
        session = open(chip, boot, firmware)?;
    }
    let mut offset = 0;
    for entry in batch {
        let width = entry.encoded.len();
        let mut row = serde_json::json!({
            "case": entry.name,
            "group": entry.group,
            "batch": index,
            "encoded": hex(&entry.encoded),
            "model": hex(&entry.model),
        });
        match &outcome {
            Ok(output) => {
                let observed = &output[offset..offset + width];
                let matched = observed == entry.model.as_slice();
                row["observed"] = serde_json::json!(hex(observed));
                row["matches_model"] = serde_json::json!(matched);
                row["encoder_matches_model"] =
                    serde_json::json!(entry.encoded == entry.model);
                row["transported"] =
                    serde_json::json!(observed == entry.encoded.as_slice());
                *failures += u32::from(!matched);
            }
            Err(error) => {
                row["matches_model"] = serde_json::json!(false);
                row["transported"] = serde_json::json!(false);
                row["error"] = serde_json::json!(error);
                *failures += 1;
            }
        }
        println!("{row}");
        offset += width;
    }
    Ok(session)
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 3 {
        return Err("usage: rngd-pcie-transport-probe CHIP BOOT FIRMWARE".into());
    }
    let chip = args[0].parse()?;
    let boot = std::fs::read(&args[1])?;
    let firmware = std::fs::read(&args[2])?;
    let mut cases = Vec::new();
    cases.extend(channel_register_cases());
    cases.extend(transfer_plan_cases());
    cases.extend(parameter_cases());
    cases.extend(descriptor_cases());
    cases.extend(control_cases());
    cases.extend(interrupt_cases());
    cases.extend(status_decode_cases());
    cases.extend(management_cases());
    cases.extend(processing_element_cases());
    cases.extend(management_status_cases());
    cases.extend(bridge_identity_cases());
    cases.extend(link_status_cases());
    cases.extend(window_cases());
    match bar_mmap_cases() {
        Ok(mapped) => cases.extend(mapped),
        Err(error) => {
            eprintln!("BAR mapping model: {error}");
            cases.push(case(
                "bar-mmap",
                "bar-mmap/device-model".to_string(),
                rejected(),
                accepted(&words(&[1])),
            ));
        }
    }
    let mut session = open(chip, &boot, &firmware)?;
    let mut failures = 0_u32;
    let mut batch: Vec<&Case> = Vec::new();
    let mut payload: Vec<u8> = Vec::new();
    let mut index = 0_u32;
    for entry in &cases {
        if payload.len() + entry.encoded.len() > BATCH_BYTES {
            session = deliver(
                session, chip, &boot, &firmware, &batch, &payload, index,
                &mut failures,
            )?;
            batch.clear();
            payload.clear();
            index += 1;
        }
        payload.extend_from_slice(&entry.encoded);
        batch.push(entry);
    }
    session = deliver(
        session, chip, &boot, &firmware, &batch, &payload, index, &mut failures,
    )?;
    drop(session);
    eprintln!("cases {}", cases.len());
    if failures > 0 {
        return Err(format!(
            "{failures} PCI and MMIO transport cases miss their model"
        )
        .into());
    }
    Ok(())
}
