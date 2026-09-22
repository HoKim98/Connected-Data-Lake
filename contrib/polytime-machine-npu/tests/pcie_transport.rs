//! The PCI and MMIO transport contract, recomputed from the driver's declared
//! bitfield positions and checked against both the crate's encoders and the
//! pinned hardware run.
//!
//! Every claim here names a register layout the RNGD 2026.3.1 driver source
//! declares: channel blocks 0x40 apart above BAR0 `0x40000400`, the virtual
//! function's block 0x400 lower, `plda_dma_src_param_t` and
//! `plda_dma_dest_param_t` with the interface at bits 0-3 and the TLP type at
//! 16-18, `plda_dma_control_t` with start at 0 and the scatter/gather type at
//! 24-25, `plda_pcie_dma_desc2_t` with the length at bits 8-31 of the control
//! word and the next address at bits 5-63 of the link word,
//! `plda_dma_status_t` with the per-side error codes at 8-11, 16-23 and 24-29,
//! `plda_istatus_host_t`, `plda_istatus_local_t` and `msix_int_src_status_t`.
use polytime_machine_npu::arch::furiosa::rngd::{
    pcie::{
        self, BridgeVersion, Control, Descriptor, DescriptorInterface,
        Direction, Function, HostInterrupts, Interface, LinkStatus,
        LocalInterrupts, ManagementStatus, Parameters, ScatterGather, Status,
        TlpType, Transfer,
    },
    pcie_mapping,
};

const BRIDGE_BASE: u64 = 0x4000_0000;
const WINDOW_BYTES: u64 = 0x4000;
const ADDRESS_LIMIT: u64 = 1 << 47;
const SOURCE_OPERAND: u64 = 0x1_0000_0000;
const DESTINATION_OPERAND: u64 = 0x2_0000_0000;
const NEXT_OPERAND: u64 = 0x3_0000_0000;
const OPERAND_LENGTH: u32 = 0x1000;
const ROW: usize = 32;
const ACCEPTED: u8 = 0x00;

/// Case counts the single probe run publishes, one entry per mode group.
const GROUPS: [(&str, usize); 17] = [
    ("channel-register", 186),
    ("transfer-plan", 596),
    ("parameters", 82),
    ("descriptor", 569),
    ("control-word", 209),
    ("interrupt-mask", 258),
    ("interrupt-acknowledge", 66),
    ("host-status", 40),
    ("local-status", 40),
    ("dma-status", 376),
    ("management-doorbell", 49),
    ("pe-doorbell", 25),
    ("msix-source", 40),
    ("bridge-identity", 41),
    ("link-status", 40),
    ("bar-window", 236),
    ("bar-mmap", 57),
];

/// Every BAR0-relative offset the `PLDA_REG` address map declares outside the
/// per-channel DMA block.
const PLDA_REGISTERS: [u64; 36] = [
    0x0, 0x4, 0x8, 0x10, 0x14, 0x18, 0x84, 0x88, 0x98, 0xa4, 0xc0, 0xc4, 0xc8,
    0xcc, 0xd8, 0xe0, 0x150, 0x154, 0x174, 0x180, 0x184, 0x188, 0x18c, 0x190,
    0x194, 0x19c, 0x340, 0x344, 0x348, 0x34c, 0x350, 0x354, 0x358, 0x35c,
    0x360, 0x364,
];

const INTERFACES: [(Interface, u8); 10] = [
    (Interface::Pcie, 0),
    (Interface::AxiMaster, 3),
    (Interface::AxiMaster0, 4),
    (Interface::AxiMaster1, 5),
    (Interface::AxiMaster2, 6),
    (Interface::AxiMaster3, 7),
    (Interface::AxiSlave0, 8),
    (Interface::AxiSlave1, 9),
    (Interface::AxiSlave2, 10),
    (Interface::AxiSlave3, 11),
];

const TLP_TYPES: [(TlpType, u8); 6] = [
    (TlpType::Memory, 0),
    (TlpType::MemoryLocked, 1),
    (TlpType::Io, 2),
    (TlpType::TranslationRequest, 3),
    (TlpType::Message, 4),
    (TlpType::TranslatedMemory, 5),
];

const DESCRIPTOR_INTERFACES: [(DescriptorInterface, u8); 6] = [
    (DescriptorInterface::Pcie, 0),
    (DescriptorInterface::AxiMaster, 3),
    (DescriptorInterface::AxiMaster0, 4),
    (DescriptorInterface::AxiMaster1, 5),
    (DescriptorInterface::AxiMaster2, 6),
    (DescriptorInterface::AxiMaster3, 7),
];

const SCATTER_GATHER: [(Option<ScatterGather>, u8, bool, bool); 5] = [
    (None, 0, true, true),
    (Some(ScatterGather::Separate), 0, false, false),
    (Some(ScatterGather::Source), 1, false, true),
    (Some(ScatterGather::Destination), 2, true, false),
    (Some(ScatterGather::Combined), 3, false, false),
];

const DIRECTIONS: [(Direction, (u8, u8), (u8, u8)); 7] = [
    (Direction::HostToDevice, (0, 0), (4, 0)),
    (Direction::DeviceToHost, (4, 0), (0, 0)),
    (Direction::PeerToDevice { translated: false }, (0, 0), (4, 0)),
    (Direction::PeerToDevice { translated: true }, (0, 5), (4, 0)),
    (Direction::DeviceToPeer { translated: false }, (4, 0), (0, 0)),
    (Direction::DeviceToPeer { translated: true }, (4, 0), (0, 5)),
    (Direction::DeviceToDevice, (4, 0), (4, 0)),
];

/// Insert a value into the bit field a driver structure declares.
fn insert(word: &mut u64, value: u64, offset: u32, width: u32) {
    let mask = if width >= 64 {
        u64::MAX
    } else {
        (1_u64 << width) - 1
    };
    *word |= (value & mask) << offset;
}

fn evidence() -> serde_json::Value {
    serde_json::from_str(include_str!("reference/rngd-pcie-transport.json"))
        .expect("pinned PCI and MMIO transport evidence")
}

fn verified() -> bool {
    evidence()["pcie_transport_verified"]
        .as_bool()
        .unwrap_or(false)
}

fn rows() -> Vec<serde_json::Value> {
    evidence()["cases"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

fn recorded(name: &str) -> serde_json::Value {
    rows()
        .into_iter()
        .find(|row| row["case"] == serde_json::json!(name))
        .expect("the run records this case")
}

/// The probe's record shape: an acceptance tag, the payload, and zero padding
/// to the 32-byte Tensor DMA row the transport copies.
fn record(body: &[u8]) -> String {
    let mut bytes = vec![ACCEPTED];
    bytes.extend_from_slice(body);
    let remainder = bytes.len() % ROW;
    if remainder != 0 {
        bytes.resize(bytes.len() + ROW - remainder, 0);
    }
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn word_record(values: &[u32]) -> String {
    let mut body = Vec::new();
    for value in values {
        body.extend_from_slice(&value.to_le_bytes());
    }
    record(&body)
}

fn register_record(address: u64, value: u32) -> String {
    let mut body = address.to_le_bytes().to_vec();
    body.extend_from_slice(&value.to_le_bytes());
    record(&body)
}

/// Model of the channel register address.
fn model_channel_register(
    physical: bool,
    channel: u8,
    register: u16,
) -> Option<u64> {
    if channel >= 8 || !(0x400..=0x428).contains(&register) || register % 4 != 0
    {
        return None;
    }
    let block = if physical { 0x400 } else { 0 };
    Some(
        BRIDGE_BASE
            + block
            + u64::from(register - 0x400)
            + u64::from(channel) * 0x40,
    )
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
    let mut word = 0;
    insert(&mut word, u64::from(interface), 0, 4);
    insert(&mut word, u64::from(tlp_type), 16, 3);
    insert(&mut word, u64::from(no_write), 19, 1);
    insert(&mut word, u64::from(attributes), 20, 3);
    insert(&mut word, u64::from(ecrc_forward), 23, 1);
    insert(&mut word, u64::from(traffic_class), 24, 3);
    u32::try_from(word).ok()
}

/// Model of DMA_CONTROL from the crate's named modes.
fn model_control(control: Control, scatter_gather_type: u8) -> u32 {
    let bit = |present: bool, position: u8| {
        if present {
            1_u64 << position
        } else {
            0
        }
    };
    let mut word = 0;
    insert(&mut word, u64::from(control.start), 0, 1);
    insert(&mut word, u64::from(control.pause), 1, 1);
    insert(&mut word, u64::from(control.scatter_gather.is_some()), 3, 1);
    insert(
        &mut word,
        bit(control.stop_when_length, 1)
            | bit(control.enable_end_of_packet, 2)
            | bit(control.stop_when_error, 3),
        4,
        4,
    );
    insert(
        &mut word,
        bit(control.irq_when_end, 0)
            | bit(control.irq_when_error, 1)
            | bit(control.irq_when_end_of_packet, 2),
        8,
        4,
    );
    insert(
        &mut word,
        bit(control.irq_to_local, 0) | bit(control.irq_to_host, 1),
        12,
        2,
    );
    insert(&mut word, u64::from(control.descriptor_updated), 23, 1);
    insert(&mut word, u64::from(scatter_gather_type), 24, 2);
    let interface = |value: DescriptorInterface| -> u64 {
        DESCRIPTOR_INTERFACES
            .into_iter()
            .find(|(named, _)| *named == value)
            .map_or(0, |(_, id)| u64::from(id))
    };
    insert(&mut word, interface(control.descriptor_interface), 26, 3);
    insert(
        &mut word,
        interface(control.second_descriptor_interface),
        29,
        3,
    );
    u32::try_from(word & 0xffff_ffff).unwrap_or(0)
}

/// The driver's ordinary transfer policy, stated in field values.
fn model_transfer_control(scatter_gather_type: Option<u8>) -> u32 {
    let mut word = 0;
    insert(&mut word, 1, 0, 1);
    insert(&mut word, u64::from(scatter_gather_type.is_some()), 3, 1);
    insert(&mut word, 0b1010, 4, 4);
    insert(&mut word, 0b0011, 8, 4);
    insert(&mut word, 0b10, 12, 2);
    insert(&mut word, u64::from(scatter_gather_type.unwrap_or(0)), 24, 2);
    u32::try_from(word).unwrap_or(0)
}

/// Model of the 32-byte scatter/gather descriptor.
#[allow(clippy::too_many_arguments)]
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
    let fits = |address: u64| {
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
        || !fits(source)
        || !fits(destination)
    {
        return None;
    }
    let mut control = 0;
    insert(&mut control, u64::from(request_status), 0, 1);
    insert(&mut control, u64::from(descriptor_type), 1, 3);
    insert(&mut control, u64::from(interrupt_condition), 4, 4);
    insert(&mut control, u64::from(length), 8, 24);
    let mut next = 0;
    insert(&mut next, u64::from(stop_condition), 0, 4);
    insert(&mut next, u64::from(next_ready), 4, 1);
    insert(&mut next, next_address >> 5, 5, 59);
    let mut bytes = [0_u8; 32];
    bytes[4..8].copy_from_slice(&u32::try_from(control).ok()?.to_le_bytes());
    bytes[8..16].copy_from_slice(&next.to_le_bytes());
    bytes[16..24].copy_from_slice(&source.to_le_bytes());
    bytes[24..32].copy_from_slice(&destination.to_le_bytes());
    Some(bytes)
}

/// Model of the channel status decode, in `plda_dma_status_t` field order.
fn model_status(word: u32) -> Vec<u32> {
    let bit = |offset: u32| u32::from(word & (1 << offset) != 0);
    let source_error = (word >> 8) & 0xf;
    let destination_error = (word >> 16) & 0xff;
    let descriptor_error = (word >> 24) & 0x3f;
    let errored = bit(3) == 1
        || bit(4) == 1
        || bit(7) == 1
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

#[test]
fn channel_blocks_stand_sixty_four_bytes_apart_inside_the_dma_block() {
    for (physical, function) in
        [(true, Function::Physical), (false, Function::Virtual)]
    {
        for channel in 0..pcie::CHANNELS {
            for register in (0x400_u16..=0x428).step_by(4) {
                let address = function
                    .channel_register(channel, register)
                    .expect("the block accepts every declared register");
                assert_eq!(
                    Some(address),
                    model_channel_register(physical, channel, register),
                    "channel {channel} register {register:#06x}"
                );
            }
        }
        for (channel, register) in
            [(8_u8, 0x400_u16), (255, 0x400), (0, 0x3fc), (0, 0x42c), (0, 0x402)]
        {
            assert!(function.channel_register(channel, register).is_err());
            assert_eq!(
                None,
                model_channel_register(physical, channel, register)
            );
        }
    }
}

#[test]
fn virtual_function_block_starts_one_kilobyte_below_the_physical_block() {
    for channel in 0..pcie::CHANNELS {
        for register in (0x400_u16..=0x428).step_by(4) {
            let physical = Function::Physical
                .channel_register(channel, register)
                .expect("physical address");
            let virtualized = Function::Virtual
                .channel_register(channel, register)
                .expect("virtual address");
            assert_eq!(physical - virtualized, 0x400);
        }
    }
    assert_eq!(
        Function::Virtual.host_interrupt_status()
            - Function::Physical.host_interrupt_status(),
        0x3000
    );
    assert_eq!(
        Function::Virtual.local_interrupt_mask()
            - Function::Physical.local_interrupt_mask(),
        0x3000
    );
}

#[test]
fn transfer_plans_publish_parameters_addresses_length_then_control() {
    for (physical, function) in
        [(true, Function::Physical), (false, Function::Virtual)]
    {
        for channel in 0..pcie::CHANNELS {
            for (direction, source_id, destination_id) in DIRECTIONS {
                for (mode, mode_type, _, _) in SCATTER_GATHER {
                    let writes = Transfer {
                        function,
                        channel,
                        direction,
                        source: SOURCE_OPERAND,
                        destination: DESTINATION_OPERAND,
                        length: OPERAND_LENGTH,
                        scatter_gather: mode,
                    }
                    .writes()
                    .expect("the plan stays inside every contract");
                    let expected = [
                        model_parameters(
                            source_id.0,
                            source_id.1,
                            false,
                            0,
                            false,
                            0,
                        )
                        .expect("source parameters"),
                        model_parameters(
                            destination_id.0,
                            destination_id.1,
                            false,
                            0,
                            false,
                            0,
                        )
                        .expect("destination parameters"),
                        0,
                        1,
                        0,
                        2,
                        OPERAND_LENGTH,
                        model_transfer_control(mode.map(|_| mode_type)),
                    ];
                    for (index, write) in writes.into_iter().enumerate() {
                        let register = 0x400
                            + u16::try_from(index * 4).expect("register step");
                        assert_eq!(
                            Some(write.bar0_offset),
                            model_channel_register(physical, channel, register)
                        );
                        assert_eq!(write.value, expected[index]);
                    }
                    assert_eq!(writes[7].value & 1, 1, "control starts the DMA");
                }
            }
        }
    }
}

#[test]
fn scatter_gather_modes_select_the_descriptor_list_side() {
    for (mode, mode_type, source_linear, destination_linear) in SCATTER_GATHER {
        let control = Transfer {
            function: Function::Physical,
            channel: 0,
            direction: Direction::HostToDevice,
            source: SOURCE_OPERAND,
            destination: DESTINATION_OPERAND,
            length: OPERAND_LENGTH,
            scatter_gather: mode,
        }
        .writes()
        .expect("aligned operands")[7]
            .value;
        assert_eq!(
            control,
            model_transfer_control(mode.map(|_| mode_type)),
            "scatter/gather type {mode_type}"
        );
        assert_eq!(control & 8 != 0, mode.is_some());
        for (address, linear) in [
            (SOURCE_OPERAND + 8, source_linear),
            (DESTINATION_OPERAND + 8, destination_linear),
        ] {
            let plan = Transfer {
                function: Function::Physical,
                channel: 0,
                direction: Direction::HostToDevice,
                source: if address == SOURCE_OPERAND + 8 {
                    address
                } else {
                    SOURCE_OPERAND
                },
                destination: if address == DESTINATION_OPERAND + 8 {
                    address
                } else {
                    DESTINATION_OPERAND
                },
                length: OPERAND_LENGTH,
                scatter_gather: mode,
            }
            .writes();
            assert_eq!(
                plan.is_ok(),
                linear,
                "an unaligned operand suits a linear side alone"
            );
        }
    }
}

#[test]
fn parameters_place_interface_tlp_attributes_and_class() {
    for (interface, interface_id) in INTERFACES {
        for (tlp_type, tlp_id) in TLP_TYPES {
            for attributes in 0..=7_u8 {
                for traffic_class in 0..=7_u8 {
                    for no_write in [false, true] {
                        for ecrc_forward in [false, true] {
                            let word = Parameters {
                                interface,
                                tlp_type,
                                translation_request_no_write: no_write,
                                attributes,
                                ecrc_forward,
                                traffic_class,
                            }
                            .encode()
                            .expect("three-bit fields");
                            assert_eq!(
                                Some(word),
                                model_parameters(
                                    interface_id,
                                    tlp_id,
                                    no_write,
                                    attributes,
                                    ecrc_forward,
                                    traffic_class,
                                )
                            );
                        }
                    }
                }
            }
        }
    }
    for (attributes, traffic_class) in [(8_u8, 0_u8), (0, 8)] {
        assert!(Parameters {
            interface: Interface::Pcie,
            tlp_type: TlpType::Memory,
            translation_request_no_write: false,
            attributes,
            ecrc_forward: false,
            traffic_class,
        }
        .encode()
        .is_err());
    }
    assert_eq!(
        Parameters {
            interface: Interface::Pcie,
            tlp_type: TlpType::TranslatedMemory,
            translation_request_no_write: false,
            attributes: 0,
            ecrc_forward: false,
            traffic_class: 0,
        }
        .encode()
        .ok(),
        Some(0x0005_0000)
    );
}

#[test]
fn descriptor_packs_type_interrupt_length_stop_ready_and_addresses() {
    for descriptor_type in 0..8_u8 {
        for interrupt_condition in 0..16_u8 {
            for stop_condition in 0..16_u8 {
                for next_ready in [false, true] {
                    for request_status in [false, true] {
                        let bytes = Descriptor {
                            request_status,
                            descriptor_type,
                            interrupt_condition,
                            length: OPERAND_LENGTH,
                            stop_condition,
                            next_ready,
                            next_address: NEXT_OPERAND,
                            source: SOURCE_OPERAND,
                            destination: DESTINATION_OPERAND,
                        }
                        .encode()
                        .expect("every declared field value");
                        assert_eq!(
                            Some(bytes),
                            model_descriptor(
                                request_status,
                                descriptor_type,
                                interrupt_condition,
                                OPERAND_LENGTH,
                                stop_condition,
                                next_ready,
                                NEXT_OPERAND,
                                SOURCE_OPERAND,
                                DESTINATION_OPERAND,
                            )
                        );
                        assert_eq!(&bytes[..4], &[0, 0, 0, 0]);
                    }
                }
            }
        }
    }
    for length in [1_u32, 2, 31, 32, 0xfff, 0xffff, 0xff_ffff, 0x100_0000] {
        let bytes = Descriptor {
            request_status: false,
            descriptor_type: 0,
            interrupt_condition: 0,
            length,
            stop_condition: 0,
            next_ready: false,
            next_address: NEXT_OPERAND,
            source: SOURCE_OPERAND,
            destination: DESTINATION_OPERAND,
        }
        .encode()
        .expect("lengths through one page");
        assert_eq!(
            Some(bytes),
            model_descriptor(
                false,
                0,
                0,
                length,
                0,
                false,
                NEXT_OPERAND,
                SOURCE_OPERAND,
                DESTINATION_OPERAND,
            )
        );
    }
    // The zero 24-bit length representation denotes exactly 16 MiB.
    let bytes = Descriptor {
        request_status: false,
        descriptor_type: 0,
        interrupt_condition: 0,
        length: 0x100_0000,
        stop_condition: 0,
        next_ready: false,
        next_address: NEXT_OPERAND,
        source: SOURCE_OPERAND,
        destination: DESTINATION_OPERAND,
    }
    .encode()
    .expect("one page");
    assert_eq!(&bytes[4..8], &[0, 0, 0, 0]);
}

#[test]
fn descriptor_rejects_fields_and_extents_outside_the_contract() {
    let base = Descriptor {
        request_status: false,
        descriptor_type: 0,
        interrupt_condition: 0,
        length: OPERAND_LENGTH,
        stop_condition: 0,
        next_ready: false,
        next_address: NEXT_OPERAND,
        source: SOURCE_OPERAND,
        destination: DESTINATION_OPERAND,
    };
    let mut rejected = Vec::new();
    rejected.push(Descriptor { length: 0, ..base });
    rejected.push(Descriptor {
        length: 0x100_0001,
        ..base
    });
    rejected.push(Descriptor {
        next_address: NEXT_OPERAND + 16,
        ..base
    });
    rejected.push(Descriptor {
        next_address: ADDRESS_LIMIT,
        ..base
    });
    rejected.push(Descriptor {
        source: ADDRESS_LIMIT,
        ..base
    });
    rejected.push(Descriptor {
        destination: ADDRESS_LIMIT - 32,
        ..base
    });
    rejected.push(Descriptor {
        descriptor_type: 8,
        ..base
    });
    rejected.push(Descriptor {
        interrupt_condition: 16,
        ..base
    });
    rejected.push(Descriptor {
        stop_condition: 16,
        ..base
    });
    for descriptor in rejected {
        assert!(descriptor.encode().is_err());
        assert_eq!(
            None,
            model_descriptor(
                descriptor.request_status,
                descriptor.descriptor_type,
                descriptor.interrupt_condition,
                descriptor.length,
                descriptor.stop_condition,
                descriptor.next_ready,
                descriptor.next_address,
                descriptor.source,
                descriptor.destination,
            )
        );
    }
}

#[test]
fn control_word_places_every_named_field() {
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
    let positions = [
        (Control { start: true, ..base }, 1_u32 << 0),
        (Control { pause: true, ..base }, 1 << 1),
        (
            Control {
                stop_when_length: true,
                ..base
            },
            1 << 5,
        ),
        (
            Control {
                enable_end_of_packet: true,
                ..base
            },
            1 << 6,
        ),
        (
            Control {
                stop_when_error: true,
                ..base
            },
            1 << 7,
        ),
        (
            Control {
                irq_when_end: true,
                ..base
            },
            1 << 8,
        ),
        (
            Control {
                irq_when_error: true,
                ..base
            },
            1 << 9,
        ),
        (
            Control {
                irq_when_end_of_packet: true,
                ..base
            },
            1 << 10,
        ),
        (
            Control {
                irq_to_local: true,
                ..base
            },
            1 << 12,
        ),
        (
            Control {
                irq_to_host: true,
                ..base
            },
            1 << 13,
        ),
        (
            Control {
                descriptor_updated: true,
                ..base
            },
            1 << 23,
        ),
    ];
    for (control, position) in positions {
        assert_eq!(control.encode(), position);
        assert_eq!(control.encode(), model_control(control, 0));
    }
    for (mode, mode_type, _, _) in SCATTER_GATHER {
        for (first, first_id) in DESCRIPTOR_INTERFACES {
            for (second, second_id) in DESCRIPTOR_INTERFACES {
                let control = Control {
                    descriptor_interface: first,
                    second_descriptor_interface: second,
                    ..Control::transfer(mode)
                };
                let mut expected = model_transfer_control(
                    mode.map(|_| mode_type),
                );
                expected |= u32::from(first_id) << 26;
                expected |= u32::from(second_id) << 29;
                assert_eq!(control.encode(), expected);
                assert_eq!(control.encode(), model_control(control, mode_type));
            }
        }
    }
    assert_eq!(Control::transfer(None).encode(), 0x0000_23a1);
    assert_eq!(
        Control::transfer(Some(ScatterGather::Source)).encode(),
        0x0100_23a9
    );
    assert_eq!(
        Control::transfer(Some(ScatterGather::Destination)).encode(),
        0x0200_23a9
    );
    assert_eq!(
        Control::transfer(Some(ScatterGather::Combined)).encode(),
        0x0300_23a9
    );
    assert_eq!(
        Control::transfer(Some(ScatterGather::Separate)).encode(),
        0x0000_23a9
    );
}

#[test]
fn interrupt_mask_updates_only_the_named_channel() {
    for function in [Function::Physical, Function::Virtual] {
        for channel in 0..pcie::CHANNELS {
            for snapshot in [0_u32, 0xffff_ffff, 0x8000_0000, 0x0001_0303] {
                for end_enabled in [false, true] {
                    for error_enabled in [false, true] {
                        let write = pcie::interrupt_mask(
                            function,
                            channel,
                            snapshot,
                            end_enabled,
                            error_enabled,
                        )
                        .expect("reserved channel");
                        let end = 1_u32 << channel;
                        let error = 1_u32 << (channel + 8);
                        let expected = (snapshot & !(end | error))
                            | if end_enabled { end } else { 0 }
                            | if error_enabled { error } else { 0 };
                        assert_eq!(write.value, expected);
                        assert_eq!(
                            write.value & !(end | error),
                            snapshot & !(end | error),
                            "other sources keep their enable bits"
                        );
                        assert_eq!(
                            write.bar0_offset,
                            function.host_interrupt_mask()
                        );
                    }
                }
            }
        }
        assert!(
            pcie::interrupt_mask(function, pcie::CHANNELS, 0, true, true)
                .is_err()
        );
    }
    assert_eq!(
        pcie::interrupt_mask(
            Function::Physical,
            2,
            0x8000_0000,
            true,
            true
        )
        .expect("channel two")
        .value,
        0x8000_0404
    );
}

#[test]
fn acknowledgement_writes_only_the_observed_channel_bits() {
    for function in [Function::Physical, Function::Virtual] {
        for channel in 0..pcie::CHANNELS {
            for observed in [0_u32, 0xffff_ffff, 0x8000_0000, 0x0001_0303] {
                let write = pcie::acknowledge(function, channel, observed)
                    .expect("reserved channel");
                let mask = (1_u32 << channel) | (1_u32 << (channel + 8));
                assert_eq!(write.value, observed & mask);
                assert_eq!(
                    write.bar0_offset,
                    function.host_interrupt_status()
                );
            }
        }
        assert!(pcie::acknowledge(function, pcie::CHANNELS, 0).is_err());
    }
}

#[test]
fn management_acknowledgement_preserves_other_doorbells() {
    for index in 0..16_u8 {
        for observed in [0x0000_0500_u32, 0x00ff_ff00, 0xffff_ffff] {
            let write = pcie::acknowledge_management(index, observed)
                .expect("declared doorbell index");
            assert_eq!(write.value, observed & (1 << (index + 8)));
            assert_eq!(write.bar0_offset, pcie::MSIX + 0x2010);
        }
    }
    assert!(pcie::acknowledge_management(16, 0xffff_ffff).is_err());
    assert_eq!(
        pcie::acknowledge_management(0, 0x0000_0500)
            .expect("doorbell zero")
            .value,
        0x0000_0100
    );
}

#[test]
fn host_and_local_status_words_decode_their_named_fields() {
    let words: Vec<u32> = (0..32)
        .map(|bit| 1_u32 << bit)
        .chain([0x0001_0203, 0xa5a5_a5a5, 0x1234_5678, 0xffff_ffff])
        .collect();
    for word in words {
        let host = HostInterrupts(word);
        assert_eq!(host.dma_end(), word & 0xff);
        assert_eq!(host.dma_error(), (word >> 8) & 0xff);
        assert_eq!(host.local_requests(), (word >> 16) & 0xffff);
        assert_eq!(host.dma_requests(), word & 0xffff);
        let local = LocalInterrupts(word);
        assert_eq!(local.dma_end(), word & 0xff);
        assert_eq!(local.dma_error(), (word >> 8) & 0xff);
        assert_eq!(local.axi_translation_events(), (word >> 16) & 0xf);
        assert_eq!(local.pcie_translation_events(), (word >> 20) & 0xf);
        assert_eq!(local.power_message_interrupts(), (word >> 24) & 0xff);
    }
}

#[test]
fn channel_status_decodes_completion_and_error_codes() {
    let mut words: Vec<u32> = (0..32).map(|bit| 1_u32 << bit).collect();
    words.extend((0..16_u32).map(|code| code << 8));
    words.extend((0..256_u32).map(|code| code << 16));
    words.extend((0..64_u32).map(|code| code << 24));
    for word in words {
        assert_eq!(status_fields(Status(word)), model_status(word));
    }
    let complete = Status(1);
    assert!(complete.reached_length());
    assert!(!complete.has_error());
    let faulted = Status(1 << 3);
    assert!(faulted.has_error());
}

#[test]
fn bridge_window_accepts_the_plda_block_alone() {
    for function in [Function::Physical, Function::Virtual] {
        for channel in 0..pcie::CHANNELS {
            for register in (0x400_u16..=0x428).step_by(4) {
                let address = function
                    .channel_register(channel, register)
                    .expect("declared register");
                let offset = pcie_mapping::window_offset(address)
                    .expect("the channel block sits inside the window");
                assert_eq!(
                    u64::try_from(offset).ok(),
                    Some(address - BRIDGE_BASE)
                );
            }
        }
        for address in [
            function.host_interrupt_status(),
            function.host_interrupt_mask(),
            function.local_interrupt_status(),
            function.local_interrupt_mask(),
        ] {
            assert!(pcie_mapping::window_offset(address).is_ok());
        }
    }
    assert_eq!(pcie_mapping::window_offset(BRIDGE_BASE).ok(), Some(0));
    assert!(pcie_mapping::window_offset(BRIDGE_BASE + WINDOW_BYTES - 4).is_ok());
    for address in [
        BRIDGE_BASE + WINDOW_BYTES,
        BRIDGE_BASE + WINDOW_BYTES - 2,
        BRIDGE_BASE - 4,
        BRIDGE_BASE + 2,
        0,
        u64::MAX,
        pcie::MANAGEMENT_SOURCE_STATUS,
        pcie::MANAGEMENT_SOURCE_CLEAR,
    ] {
        assert!(
            pcie_mapping::window_offset(address).is_err(),
            "{address:#x} sits outside the mapped PLDA block"
        );
    }
    assert_eq!(pcie_mapping::MAPPED_BYTES, 0x4000);
}

#[test]
fn bridge_version_names_the_plda_product_and_its_engine_count() {
    for word in (0..32)
        .map(|bit| 1_u32 << bit)
        .chain([0x0851_1001, 0x0000_0000, 0xffff_ffff])
    {
        let decoded = BridgeVersion(word);
        let mut expected = 0_u64;
        insert(&mut expected, u64::from(decoded.version()), 0, 12);
        insert(&mut expected, u64::from(decoded.product_id()), 12, 12);
        insert(&mut expected, u64::from(decoded.dma_channels()), 24, 4);
        assert_eq!(u32::try_from(expected).ok(), Some(word & 0x0fff_ffff));
        assert_eq!(decoded.version(), word & 0xfff);
        assert_eq!(decoded.product_id(), (word >> 12) & 0xfff);
        assert_eq!(decoded.dma_channels(), (word >> 24) & 0xf);
        assert_eq!(decoded.recognized(), decoded.product_id() == 0x511);
    }
    let rngd = BridgeVersion(0x0851_1001);
    assert!(rngd.recognized());
    assert_eq!(rngd.product_id(), pcie::PRODUCT_ID);
    assert_eq!(rngd.dma_channels(), u32::from(pcie::CHANNELS));
}

#[test]
fn link_status_decodes_width_speed_and_the_payload_selectors() {
    for word in (0..32)
        .map(|bit| 1_u32 << bit)
        .chain([0x3200_0510, 0x0000_0000, 0xffff_ffff])
    {
        let decoded = LinkStatus(word);
        assert_eq!(decoded.link_width(), word & 0xff);
        assert_eq!(decoded.link_speed(), (word >> 8) & 0x3f);
        assert_eq!(decoded.max_payload(), (word >> 24) & 0xf);
        assert_eq!(decoded.max_read_request(), (word >> 28) & 0xf);
        assert_eq!(decoded.payload_bytes(), 128 << decoded.max_payload());
        assert_eq!(
            decoded.read_request_bytes(),
            128 << decoded.max_read_request()
        );
    }
    // Sixteen lanes at speed five, a 512-byte payload and 1024-byte reads.
    let negotiated = LinkStatus(0x3200_0510);
    assert_eq!(negotiated.link_width(), 16);
    assert_eq!(negotiated.link_speed(), 5);
    assert_eq!(negotiated.payload_bytes(), 512);
    assert_eq!(negotiated.read_request_bytes(), 1024);
}

#[test]
fn msix_source_word_separates_processing_elements_from_doorbells() {
    for word in (0..32)
        .map(|bit| 1_u32 << bit)
        .chain([0x0000_0500, 0x00ff_ff00, 0xffff_ffff])
    {
        let decoded = ManagementStatus(word);
        assert_eq!(decoded.processing_element_sources(), word & 0xff);
        assert_eq!(decoded.doorbell_sources(), (word >> 8) & 0xffff);
        assert_eq!(decoded.reserved(), (word >> 24) & 0xff);
    }
    assert_eq!(
        u32::from(pcie::PROCESSING_ELEMENT_SOURCES),
        ManagementStatus(0x0000_00ff).processing_element_sources().count_ones()
    );
    assert_eq!(
        u32::from(pcie::MANAGEMENT_DOORBELLS),
        ManagementStatus(0x00ff_ff00).doorbell_sources().count_ones()
    );
}

#[test]
fn processing_element_acknowledgement_preserves_the_doorbell_half() {
    for element in 0..pcie::PROCESSING_ELEMENT_SOURCES {
        for observed in [0x0000_0500_u32, 0x00ff_ff00, 0xffff_ffff] {
            let write = pcie::acknowledge_processing_element(element, observed)
                .expect("a declared processing element source");
            assert_eq!(write.bar0_offset, pcie::MANAGEMENT_SOURCE_CLEAR);
            assert_eq!(write.value, observed & (1 << element));
            assert_eq!(ManagementStatus(write.value).doorbell_sources(), 0);
        }
    }
    assert!(pcie::acknowledge_processing_element(
        pcie::PROCESSING_ELEMENT_SOURCES,
        0xffff_ffff
    )
    .is_err());
    // The two halves of the word never overlap.
    let element = pcie::acknowledge_processing_element(3, 0xffff_ffff)
        .expect("element three");
    let doorbell = pcie::acknowledge_management(3, 0xffff_ffff)
        .expect("doorbell three");
    assert_eq!(element.value & doorbell.value, 0);
}

#[test]
fn interrupt_namespace_registers_stand_where_the_address_map_declares() {
    for (function, displacement) in
        [(Function::Physical, 0_u64), (Function::Virtual, 0x3000)]
    {
        assert_eq!(function.bridge_version(), BRIDGE_BASE + displacement);
        assert_eq!(function.link_status(), BRIDGE_BASE + 0x18 + displacement);
        assert_eq!(
            function.local_interrupt_mask(),
            BRIDGE_BASE + 0x180 + displacement
        );
        assert_eq!(
            function.local_interrupt_status(),
            BRIDGE_BASE + 0x184 + displacement
        );
        assert_eq!(
            function.host_interrupt_mask(),
            BRIDGE_BASE + 0x188 + displacement
        );
        assert_eq!(
            function.host_interrupt_status(),
            BRIDGE_BASE + 0x18c + displacement
        );
        assert_eq!(function.msi_address(), BRIDGE_BASE + 0x190 + displacement);
        assert_eq!(function.msi_status(), BRIDGE_BASE + 0x194 + displacement);
        assert_eq!(function.power_status(), BRIDGE_BASE + 0x19c + displacement);
    }
    assert_eq!(pcie::MANAGEMENT_SOURCE_STATUS, 0x4002_2000);
    assert_eq!(pcie::MANAGEMENT_SOURCE_CLEAR, 0x4002_2010);
    assert_eq!(pcie::INITIAL_HOST_MASK, 0);
    assert_eq!(pcie::DMA_INTERRUPT_MASK, 0xffff);
    assert_eq!(pcie::MSI_VECTORS, 32);
    assert_eq!(pcie::LOCAL_VECTOR_START, 24);
    assert_eq!(pcie::LOCAL_VECTORS, 8);
    assert_eq!(
        u32::from(pcie::LOCAL_VECTOR_START) + u32::from(pcie::LOCAL_VECTORS),
        u32::from(pcie::MSI_VECTORS)
    );
}

#[test]
fn bridge_window_accepts_every_declared_plda_register() {
    for offset in PLDA_REGISTERS {
        let address = BRIDGE_BASE + offset;
        let resolved = pcie_mapping::window_offset(address)
            .expect("a declared PLDA register sits inside the window");
        assert_eq!(u64::try_from(resolved).ok(), Some(offset));
    }
    // The virtual function's interrupt block sits inside the window too.
    for offset in [0x180_u64, 0x184, 0x188, 0x18c, 0x190, 0x194, 0x19c] {
        assert!(pcie_mapping::window_offset(BRIDGE_BASE + 0x3000 + offset)
            .is_ok());
    }
}

#[test]
fn transfer_length_spans_the_whole_length_register() {
    for length in [1_u32, 0x20, 0x1000, 0x00ff_ffff, 0x0100_0000, 0xffff_ffff] {
        let transfer = Transfer {
            function: Function::Physical,
            channel: 0,
            direction: Direction::HostToDevice,
            source: SOURCE_OPERAND,
            destination: DESTINATION_OPERAND,
            length,
            scatter_gather: None,
        };
        let writes = transfer.writes().expect("a length the register holds");
        assert_eq!(writes[6].value, length);
        assert_eq!(
            writes[6].bar0_offset,
            model_channel_register(true, 0, 0x418).expect("length register")
        );
    }
    assert!(u64::from(u32::MAX) < pcie::MAX_TRANSFER_LENGTH);
    let empty = Transfer {
        function: Function::Physical,
        channel: 0,
        direction: Direction::HostToDevice,
        source: SOURCE_OPERAND,
        destination: DESTINATION_OPERAND,
        length: 0,
        scatter_gather: None,
    };
    assert!(empty.writes().is_err());
}

#[test]
fn start_request_publishes_one_descriptor_list_on_both_sides() {
    let handle = 0x4_0000_0000_u64;
    for function in [Function::Physical, Function::Virtual] {
        for (direction, source_id, destination_id) in DIRECTIONS {
            let transfer =
                Transfer::request(function, 0, handle, 0x2000, direction);
            assert_eq!(transfer.source, handle);
            assert_eq!(transfer.destination, handle);
            assert_eq!(
                transfer.scatter_gather,
                Some(ScatterGather::Combined)
            );
            let writes = transfer.writes().expect("the driver's own recipe");
            assert_eq!(
                writes[0].value,
                model_parameters(source_id.0, source_id.1, false, 0, false, 0)
                    .expect("source parameters")
            );
            assert_eq!(
                writes[1].value,
                model_parameters(
                    destination_id.0,
                    destination_id.1,
                    false,
                    0,
                    false,
                    0
                )
                .expect("destination parameters")
            );
            assert_eq!(writes[2].value, 0);
            assert_eq!(writes[3].value, 4);
            assert_eq!(writes[4].value, 0);
            assert_eq!(writes[5].value, 4);
            assert_eq!(writes[6].value, 0x2000);
            assert_eq!(writes[7].value, model_transfer_control(Some(3)));
        }
    }
    // A handle off the descriptor stride carries no plan.
    let misaligned = Transfer::request(
        Function::Physical,
        0,
        handle + 8,
        0x2000,
        Direction::HostToDevice,
    );
    assert!(misaligned.writes().is_err());
}

#[test]
fn scatter_gather_modes_name_the_descriptor_list_side() {
    for (mode, _, source_linear, destination_linear) in SCATTER_GATHER {
        assert_eq!(
            ScatterGather::linear_sides(mode),
            [source_linear, destination_linear]
        );
    }
    assert_eq!(
        u64::try_from(pcie::DESCRIPTOR_BYTES).ok(),
        Some(pcie::DESCRIPTOR_ALIGNMENT)
    );
    assert_eq!(pcie::CHANNEL_STRIDE, 0x40);
    assert_eq!(pcie::CHANNEL_MASK_ALL, 0xff);
    assert_eq!(pcie::MAX_DESCRIPTOR_TRANSFER, 1 << 24);
}

#[test]
fn pinned_evidence_declares_the_whole_enumerated_mode_space() {
    let evidence = evidence();
    let total: usize = GROUPS.iter().map(|(_, count)| count).sum();
    assert_eq!(total, 2910);
    assert_eq!(
        evidence["case_total"].as_u64(),
        u64::try_from(total).ok(),
        "the pinned evidence names a different case total"
    );
    for (group, count) in GROUPS {
        assert_eq!(
            evidence["groups"][group].as_u64(),
            u64::try_from(count).ok(),
            "{group} census"
        );
    }
    let declared = evidence["groups"]
        .as_object()
        .map(serde_json::Map::len)
        .unwrap_or_default();
    assert_eq!(declared, GROUPS.len());
}

#[test]
fn pinned_run_covers_every_enumerated_transport_mode() {
    if !verified() {
        return;
    }
    let rows = rows();
    for (group, count) in GROUPS {
        let present = rows
            .iter()
            .filter(|row| row["group"] == serde_json::json!(group))
            .count();
        assert_eq!(present, count, "{group} case count");
    }
    let total: usize = GROUPS.iter().map(|(_, count)| count).sum();
    assert_eq!(rows.len(), total);
    assert_eq!(total, 2910);
}

#[test]
fn pinned_run_matches_the_recomputed_model() {
    if !verified() {
        return;
    }
    for row in rows() {
        assert_eq!(
            row["matches_model"].as_bool(),
            Some(true),
            "{} misses the model",
            row["case"]
        );
        assert_eq!(row["observed"], row["model"]);
        assert_eq!(row["encoded"], row["model"]);
        assert_eq!(row["transported"].as_bool(), Some(true));
    }
}

#[test]
fn pinned_records_carry_the_recomputed_register_values() {
    if !verified() {
        return;
    }
    let address = model_channel_register(true, 3, 0x418)
        .expect("physical channel three length register");
    assert_eq!(
        recorded("channel-register/pf/channel-3/register-0x0418")["model"],
        serde_json::json!(record(&address.to_le_bytes()))
    );
    assert_eq!(
        recorded("parameters/pcie/translated-memory")["model"],
        serde_json::json!(word_record(&[model_parameters(0, 5, false, 0, false, 0)
            .expect("translated memory parameters")]))
    );
    assert_eq!(
        recorded("control-word/transfer-policy/sg-source")["model"],
        serde_json::json!(word_record(&[model_transfer_control(Some(1))]))
    );
    assert_eq!(
        recorded(
            "interrupt-mask/pf/channel-2/end-true/error-true/snapshot-0x80000000"
        )["model"],
        serde_json::json!(register_record(
            Function::Physical.host_interrupt_mask(),
            0x8000_0404
        ))
    );
    assert_eq!(
        recorded("management-doorbell/index-0/snapshot-0x00000500")["model"],
        serde_json::json!(register_record(pcie::MSIX + 0x2010, 0x0000_0100))
    );
    assert_eq!(
        recorded("dma-status/pattern-0x3fff0000")["model"],
        serde_json::json!(word_record(&model_status(0x3fff_0000)))
    );
    let descriptor = model_descriptor(
        false,
        3,
        5,
        OPERAND_LENGTH,
        0,
        false,
        NEXT_OPERAND,
        SOURCE_OPERAND,
        DESTINATION_OPERAND,
    )
    .expect("descriptor model");
    assert_eq!(
        recorded("descriptor/type-3/irq-5")["model"],
        serde_json::json!(record(&descriptor))
    );
}
