//! The transfer stream's contract, checked against the RNGD 2026.3.1 record.
//!
//! Every expectation below is a literal the record states, not a value this
//! crate recomputes: the channel stride, the register offsets, the descriptor
//! field positions, the vector partition and the write-one-to-clear masks all
//! appear here as the numbers
//! `contrib/polytime-machine-npu/src/arch/furiosa/rngd/pcie.rs` and
//! `pcie_mapping.rs` carry. A test that recomputed them would check this
//! crate against itself and prove nothing.
//!
//! No test here touches a device. The register offsets are arithmetic and the
//! ring is a memory protocol, so every one of them runs the same way on a
//! host and inside a guest.

use furiosa_npu_driver_rngd_guest::transfer::{
    self, ADDRESS_LIMIT, COMBINED_START, DESCRIPTOR_ALIGNMENT,
    DESCRIPTOR_BYTES, Descriptor, Direction, MAX_DESCRIPTOR_TRANSFER,
    MAX_RING_DESCRIPTORS, MSI_VECTORS, Refusal, Register, Request, Ring,
    Source, Status, Transfer,
};

/// Storage a ring's slots stand in, aligned to a descriptor.
#[repr(align(32))]
struct Slots([u8; 256]);

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn wide(bytes: &[u8], at: usize) -> u64 {
    let mut value = [0_u8; 8];
    value.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(value)
}

fn to_device(host: u64, device: u64, length: u32, next: u64) -> Transfer {
    Transfer {
        channel: 0,
        direction: Direction::ToDevice,
        host,
        device,
        length,
        next,
    }
}

#[test]
fn the_bridge_carries_eight_channels_at_a_stride_of_sixty_four() {
    assert_eq!(transfer::channel_count(), Ok(8));
    assert_eq!(transfer::channel_offset(0), Ok(0x4000_0400));
    assert_eq!(transfer::channel_offset(1), Ok(0x4000_0440));
    assert_eq!(transfer::channel_offset(7), Ok(0x4000_05c0));
    assert_eq!(transfer::channel_offset(8), Err(Refusal::Channel));
    assert_eq!(transfer::channel_offset(usize::MAX), Err(Refusal::Channel));
}

#[test]
fn every_channel_register_stands_where_the_record_places_it() {
    let expected = [
        (Register::SourceParameters, 0x4000_0400),
        (Register::DestinationParameters, 0x4000_0404),
        (Register::SourceLow, 0x4000_0408),
        (Register::SourceHigh, 0x4000_040c),
        (Register::DestinationLow, 0x4000_0410),
        (Register::DestinationHigh, 0x4000_0414),
        (Register::Length, 0x4000_0418),
        (Register::Control, 0x4000_041c),
        (Register::Status, 0x4000_0420),
        (Register::Processed, 0x4000_0424),
    ];
    for (register, offset) in expected {
        assert_eq!(transfer::register(0, register), Ok(offset), "{register:?}");
        assert_eq!(
            transfer::register(3, register),
            Ok(offset + 3 * 0x40),
            "{register:?} on channel three"
        );
        assert_eq!(transfer::register(8, register), Err(Refusal::Channel));
    }
}

#[test]
fn the_interrupt_registers_stand_where_the_record_places_them() {
    assert_eq!(transfer::bridge_version_offset(), Ok(0x4000_0000));
    assert_eq!(transfer::link_status_offset(), Ok(0x4000_0018));
    assert_eq!(transfer::local_interrupt_mask_offset(), Ok(0x4000_0180));
    assert_eq!(transfer::local_interrupt_status_offset(), Ok(0x4000_0184));
    assert_eq!(transfer::host_interrupt_mask_offset(), Ok(0x4000_0188));
    assert_eq!(transfer::host_interrupt_status_offset(), Ok(0x4000_018c));
    assert_eq!(transfer::management_status_offset(), Ok(0x4002_2000));
    assert_eq!(transfer::management_clear_offset(), Ok(0x4002_2010));
}

#[test]
fn a_descriptor_occupies_thirty_two_bytes_of_forty_seven_bit_addresses() {
    assert_eq!(transfer::descriptor_bytes(), Ok(32));
    assert_eq!(transfer::descriptor_alignment(), Ok(32));
    assert_eq!(transfer::address_bits(), Ok(47));
    assert_eq!(DESCRIPTOR_BYTES, 32);
    assert_eq!(DESCRIPTOR_ALIGNMENT, 32);
    assert_eq!(ADDRESS_LIMIT, 1 << 47);
}

#[test]
fn a_packed_descriptor_places_every_field_where_the_record_places_it() {
    let mut packed = [0xaa_u8; 64];
    let written = transfer::describe_into(
        to_device(0x1000, 0x2000, 0x100, 0),
        &mut packed,
    );
    assert_eq!(written, Ok(32));

    // Bytes 0-3 are the controller's write-back status word, which the host
    // leaves zero.
    assert_eq!(word(&packed, 0), 0);

    // Bytes 4-7 are the control word: bit 0 requests a status write-back,
    // bits 1-3 carry the descriptor type, bits 4-7 the interrupt condition
    // and bits 8-31 the length.
    let control = word(&packed, 4);
    assert_eq!(control & 1, 1, "a status write-back is requested");
    assert_eq!((control >> 1) & 0x7, 0, "the descriptor type is zero");
    assert_eq!(
        (control >> 4) & 0xf,
        0b0011,
        "the last descriptor interrupts at end and on error"
    );
    assert_eq!((control >> 8) & 0x00ff_ffff, 0x100, "the length");
    assert_eq!(control, 0x0001_0031);

    // Bytes 8-15 are the link word: bits 0-3 carry the stop condition, bit 4
    // the next-descriptor readiness and bits 5-63 the next address.
    let link = wide(&packed, 8);
    assert_eq!(
        link & 0xf,
        0b1010,
        "the last descriptor stops at length and error"
    );
    assert_eq!((link >> 4) & 1, 0, "no next descriptor follows");
    assert_eq!(link & !0x1f, 0, "the next address is absent");

    // Bytes 16-23 are the source and bytes 24-31 the destination.
    assert_eq!(
        wide(&packed, 16),
        0x1000,
        "a transfer to the device reads the host"
    );
    assert_eq!(
        wide(&packed, 24),
        0x2000,
        "a transfer to the device writes the device"
    );

    // Nothing past the descriptor is touched.
    assert_eq!(packed[32], 0xaa);
}

#[test]
fn a_transfer_from_the_device_reverses_the_two_address_fields() {
    let mut packed = [0_u8; 32];
    let transfer = Transfer {
        direction: Direction::FromDevice,
        ..to_device(0x1000, 0x2000, 0x100, 0)
    };
    assert_eq!(transfer::describe_into(transfer, &mut packed), Ok(32));
    assert_eq!(wide(&packed, 16), 0x2000, "the device is the source");
    assert_eq!(wide(&packed, 24), 0x1000, "the host is the destination");
}

#[test]
fn a_descriptor_that_carries_a_successor_links_to_it_and_stops_only_at_error() {
    let mut packed = [0_u8; 32];
    assert_eq!(
        transfer::describe_into(
            to_device(0x1000, 0x2000, 0x100, 0x4020),
            &mut packed
        ),
        Ok(32)
    );
    let control = word(&packed, 4);
    assert_eq!(
        (control >> 4) & 0xf,
        0b0010,
        "an earlier descriptor interrupts on error alone"
    );
    let link = wide(&packed, 8);
    assert_eq!(
        link & 0xf,
        0b1000,
        "an earlier descriptor stops at error alone"
    );
    assert_eq!((link >> 4) & 1, 1, "the next descriptor is ready");
    assert_eq!(link & !0x1f, 0x4020, "the next address");
}

#[test]
fn every_descriptor_refusal_names_its_own_condition() {
    let mut packed = [0_u8; 32];
    assert_eq!(
        transfer::describe_into(
            to_device(0x1000, 0x2000, 0x100, 0),
            &mut packed[..16]
        ),
        Err(Refusal::NoRoom),
        "a buffer shorter than a descriptor"
    );
    assert_eq!(
        transfer::describe_into(to_device(0x1000, 0x2000, 0, 0), &mut packed),
        Err(Refusal::Length),
        "a transfer of no bytes"
    );
    assert_eq!(
        transfer::describe_into(
            to_device(0x1000, 0x2000, MAX_DESCRIPTOR_TRANSFER + 1, 0),
            &mut packed
        ),
        Err(Refusal::Length),
        "a transfer wider than one descriptor moves"
    );
    assert_eq!(
        transfer::describe_into(
            to_device(1 << 47, 0x2000, 0x100, 0),
            &mut packed
        ),
        Err(Refusal::Address),
        "a host address beyond forty-seven bits"
    );
    assert_eq!(
        transfer::describe_into(
            to_device(0x1000, 1 << 47, 0x100, 0),
            &mut packed
        ),
        Err(Refusal::Address),
        "a device address beyond forty-seven bits"
    );
    assert_eq!(
        transfer::describe_into(
            to_device((1 << 47) - 0x10, 0x2000, 0x100, 0),
            &mut packed
        ),
        Err(Refusal::Address),
        "an extent that leaves the address space"
    );
    assert_eq!(
        transfer::describe_into(
            to_device(0x1000, 0x2000, 0x100, 0x4021),
            &mut packed
        ),
        Err(Refusal::Alignment),
        "a successor that does not start a thirty-two byte boundary"
    );
    assert_eq!(
        transfer::describe_into(
            Transfer {
                channel: 8,
                ..to_device(0x1000, 0x2000, 0x100, 0)
            },
            &mut packed
        ),
        Err(Refusal::Channel),
        "a channel outside the bridge"
    );
}

#[test]
fn a_descriptor_moving_exactly_sixteen_mebibytes_is_admitted() {
    let mut packed = [0_u8; 32];
    assert_eq!(
        transfer::describe_into(
            to_device(0x1000, 0x2000, MAX_DESCRIPTOR_TRANSFER, 0),
            &mut packed
        ),
        Ok(32),
        "the zero encoding of the length field denotes sixteen mebibytes"
    );
    assert_eq!((word(&packed, 4) >> 8) & 0x00ff_ffff, 0);
}

#[test]
fn a_host_side_is_attached_once_and_refused_until_it_is() {
    let mut packed = [0_u8; 32];
    assert_eq!(
        transfer::describe_into(to_device(0, 0x2000, 0x100, 0), &mut packed),
        Ok(32)
    );
    assert_eq!(
        transfer::submittable(&packed, Direction::ToDevice),
        Err(Refusal::Unattached)
    );
    assert_eq!(
        transfer::attach(&mut packed, Direction::ToDevice, 0),
        Err(Refusal::Unattached)
    );
    assert_eq!(
        transfer::attach(&mut packed, Direction::ToDevice, 1 << 47),
        Err(Refusal::Address)
    );
    assert_eq!(
        transfer::attach(&mut packed, Direction::ToDevice, 0x9000),
        Ok(())
    );
    assert_eq!(wide(&packed, 16), 0x9000);
    assert_eq!(transfer::submittable(&packed, Direction::ToDevice), Ok(()));
    assert_eq!(
        transfer::attach(&mut packed[..8], Direction::ToDevice, 0x9000),
        Err(Refusal::NoRoom)
    );
}

#[test]
fn the_written_back_status_word_is_the_first_word_of_a_descriptor() {
    let mut packed = [0_u8; 32];
    assert_eq!(
        transfer::describe_into(
            to_device(0x1000, 0x2000, 0x100, 0),
            &mut packed
        ),
        Ok(32)
    );
    assert_eq!(Descriptor::written_back(&packed), Ok(0));
    packed[0] = 1;
    assert_eq!(Descriptor::written_back(&packed), Ok(1));
    assert_eq!(Descriptor::written_back(&packed[..2]), Err(Refusal::NoRoom));
}

#[test]
fn the_start_plan_publishes_eight_registers_with_start_last() {
    assert_eq!(Request::steps(), 8);
    assert_eq!(Request::start_step(), 7);
    let request = Request {
        channel: 0,
        direction: Direction::ToDevice,
        list: 0x40,
        length: 0x1000,
    };
    // Host memory reaches the PCIe interface, whose identifier is zero, and
    // device memory reaches AXI4 master zero, whose identifier is four.
    assert_eq!(request.value(0), Ok(0), "the source parameter word");
    assert_eq!(request.value(1), Ok(4), "the destination parameter word");
    // Both sides hold the same descriptor-list address under the combined
    // scatter/gather mode.
    assert_eq!(request.value(2), Ok(0x40), "the source address, low half");
    assert_eq!(request.value(3), Ok(0), "the source address, high half");
    assert_eq!(
        request.value(4),
        Ok(0x40),
        "the destination address, low half"
    );
    assert_eq!(
        request.value(5),
        Ok(0),
        "the destination address, high half"
    );
    assert_eq!(request.value(6), Ok(0x1000), "the length");
    assert_eq!(request.value(7), Ok(COMBINED_START), "the control word");
    assert_eq!(request.value(8), Err(Refusal::Field));

    for (step, offset) in [
        (0, 0x4000_0400),
        (1, 0x4000_0404),
        (2, 0x4000_0408),
        (3, 0x4000_040c),
        (4, 0x4000_0410),
        (5, 0x4000_0414),
        (6, 0x4000_0418),
        (7, 0x4000_041c),
    ] {
        assert_eq!(request.offset(step), Ok(offset), "step {step}");
    }
    assert_eq!(request.offset(8), Err(Refusal::Field));
}

#[test]
fn the_control_word_carries_the_fields_the_record_names() {
    assert_eq!(COMBINED_START & 1, 1, "START stands at bit zero");
    assert_eq!((COMBINED_START >> 3) & 1, 1, "scatter/gather is enabled");
    assert_eq!((COMBINED_START >> 5) & 1, 1, "it stops at length");
    assert_eq!((COMBINED_START >> 6) & 1, 0, "end of packet is off");
    assert_eq!((COMBINED_START >> 7) & 1, 1, "it stops at error");
    assert_eq!((COMBINED_START >> 8) & 1, 1, "it interrupts at end");
    assert_eq!((COMBINED_START >> 9) & 1, 1, "it interrupts on error");
    assert_eq!(
        (COMBINED_START >> 12) & 1,
        0,
        "it does not route to the local side"
    );
    assert_eq!((COMBINED_START >> 13) & 1, 1, "it routes to the host side");
    assert_eq!(
        (COMBINED_START >> 24) & 0x3,
        3,
        "the combined scatter/gather type"
    );
    assert_eq!(
        (COMBINED_START >> 26) & 0x7,
        0,
        "the first descriptor interface is PCIe"
    );
    assert_eq!(
        (COMBINED_START >> 29) & 0x7,
        0,
        "the second descriptor interface is PCIe"
    );
    assert_eq!(COMBINED_START, 0x0300_23a9);
}

#[test]
fn a_transfer_from_the_device_reverses_the_two_parameter_words() {
    let request = Request {
        channel: 1,
        direction: Direction::FromDevice,
        list: 0x40,
        length: 0x1000,
    };
    assert_eq!(request.value(0), Ok(4), "the device is the source");
    assert_eq!(request.value(1), Ok(0), "the host is the destination");
    assert_eq!(request.offset(7), Ok(0x4000_045c));
}

#[test]
fn a_wide_descriptor_list_splits_into_the_two_address_registers() {
    let request = Request {
        channel: 0,
        direction: Direction::ToDevice,
        list: 0x7fff_ffff_ffe0,
        length: 0x1000,
    };
    assert_eq!(request.value(2), Ok(0xffff_ffe0), "the low half");
    assert_eq!(request.value(3), Ok(0x7fff), "the high half");
}

#[test]
fn every_start_refusal_names_its_own_condition() {
    let refused = |list, length| Request {
        channel: 0,
        direction: Direction::ToDevice,
        list,
        length,
    };
    assert_eq!(refused(0x40, 0).value(0), Err(Refusal::Length));
    assert_eq!(refused(0x41, 0x1000).value(0), Err(Refusal::Alignment));
    assert_eq!(refused(1 << 47, 0x1000).value(0), Err(Refusal::Address));
    assert_eq!(
        Request {
            channel: 8,
            direction: Direction::ToDevice,
            list: 0x40,
            length: 0x1000,
        }
        .value(0),
        Err(Refusal::Channel)
    );
}

#[test]
fn a_submission_is_admitted_only_for_a_channel_and_a_ring_that_hold_it() {
    assert_eq!(transfer::admit(0, 1), Ok(()));
    assert_eq!(transfer::admit(7, MAX_RING_DESCRIPTORS), Ok(()));
    assert_eq!(transfer::admit(8, 1), Err(Refusal::Channel));
    assert_eq!(transfer::admit(0, 0), Err(Refusal::Length));
    assert_eq!(
        transfer::admit(0, MAX_RING_DESCRIPTORS + 1),
        Err(Refusal::NoRoom)
    );
}

#[test]
fn a_channel_holding_a_running_transfer_is_refused_as_busy() {
    assert_eq!(transfer::idle(0, 0), Ok(()));
    assert_eq!(transfer::idle(0, 0x0300_23a8), Ok(()), "START clear");
    assert_eq!(transfer::idle(0, COMBINED_START), Err(Refusal::Running));
    assert_eq!(transfer::idle(8, 0), Err(Refusal::Channel));
}

#[test]
fn the_channel_status_word_decodes_as_the_record_declares() {
    assert!(Status(1).reached_length());
    assert!(Status(1 << 1).end_of_packet());
    assert!(Status(1 << 2).end_of_chain());
    assert!(Status(1 << 3).errored());
    assert!(Status(1 << 4).over_transfer());
    assert!(Status(1 << 6).stopped_by_user());
    assert!(Status(1 << 7).incorrect_end());
    assert_eq!(Status(0xf << 8).source_error(), 0xf);
    assert_eq!(Status(0xff << 16).destination_error(), 0xff);
    assert_eq!(Status(0x3f << 24).descriptor_error(), 0x3f);
    assert!(Status(1 << 3).has_error());
    assert!(Status(1 << 4).has_error());
    assert!(Status(1 << 7).has_error());
    assert!(Status(0x100).has_error());
    assert!(Status(0x0001_0000).has_error());
    assert!(!Status(1).has_error());
    assert!(!Status(1 << 6).has_error());
}

#[test]
fn a_completion_answers_the_finished_count_and_every_refusal_it_meets() {
    assert_eq!(transfer::settle(0, 0, 1), Ok(0), "a transfer still running");
    assert_eq!(transfer::settle(0, 1, 1), Ok(1), "it reached its length");
    assert_eq!(
        transfer::settle(0, 4, 4),
        Ok(4),
        "the chain reached its end"
    );
    assert_eq!(
        transfer::settle(0, 8, 1),
        Err(Refusal::Error),
        "an error flag"
    );
    assert_eq!(
        transfer::settle(0, 0x0001_0000, 1),
        Err(Refusal::Error),
        "a destination error code"
    );
    assert_eq!(
        transfer::settle(0, 1 << 6, 1),
        Err(Refusal::Canceled),
        "a stop request ended it"
    );
    assert_eq!(transfer::settle(8, 1, 1), Err(Refusal::Channel));
    assert_eq!(transfer::settle(0, 1, 0), Err(Refusal::Length));
    assert_eq!(
        transfer::settle(0, 1, MAX_RING_DESCRIPTORS + 1),
        Err(Refusal::NoRoom)
    );
}

#[test]
fn a_completion_that_never_arrives_answers_zero_until_the_caller_gives_up() {
    let mut attempts = 0;
    while attempts < 5 {
        assert_eq!(transfer::settle(0, 0, 1), Ok(0));
        assert_eq!(transfer::expired(attempts, 5), Ok(()));
        attempts += 1;
    }
    assert_eq!(transfer::expired(attempts, 5), Err(Refusal::Timeout));
    assert_eq!(
        transfer::expired(usize::MAX, 0),
        Ok(()),
        "a limit of zero waits without one"
    );
}

#[test]
fn the_thirty_two_vectors_partition_into_elements_doorbells_and_channels() {
    for index in 0..8 {
        assert_eq!(transfer::vector(Source::Element, index), Ok(index));
    }
    for index in 0..16 {
        assert_eq!(transfer::vector(Source::Management, index), Ok(8 + index));
    }
    for index in 0..8 {
        assert_eq!(transfer::vector(Source::Channel, index), Ok(24 + index));
    }
    assert_eq!(transfer::vector(Source::Element, 8), Err(Refusal::Vector));
    assert_eq!(
        transfer::vector(Source::Management, 16),
        Err(Refusal::Vector)
    );
    assert_eq!(transfer::vector(Source::Channel, 8), Err(Refusal::Vector));
}

#[test]
fn every_vector_below_thirty_two_names_one_source_and_one_index() {
    let mut seen = [false; MSI_VECTORS];
    for source in [Source::Element, Source::Management, Source::Channel] {
        for index in 0..source.count() {
            let vector = transfer::vector(source, index).expect("a vector");
            assert!(!seen[vector], "vector {vector} is claimed twice");
            seen[vector] = true;
            assert_eq!(transfer::vector_source(vector), Ok((source, index)));
        }
    }
    assert!(
        seen.iter().all(|claimed| *claimed),
        "every vector is claimed"
    );
    assert_eq!(
        transfer::vector_source(MSI_VECTORS),
        Err(Refusal::Uncontracted),
        "a vector this driver holds no contract for"
    );
    assert_eq!(
        transfer::vector_source(usize::MAX),
        Err(Refusal::Uncontracted)
    );
}

#[test]
fn a_channel_acknowledges_its_end_and_error_bits_of_the_host_word() {
    for channel in 0..8 {
        let vector = 24 + channel;
        assert_eq!(
            transfer::acknowledge(vector),
            Ok((1 << channel) | (1 << (channel + 8)))
        );
        assert_eq!(
            transfer::acknowledge_offset(vector),
            transfer::host_interrupt_status_offset()
        );
    }
    assert_eq!(transfer::acknowledge(24), Ok(0x0000_0101));
    assert_eq!(transfer::acknowledge(31), Ok(0x0000_8080));
}

#[test]
fn an_element_and_a_doorbell_acknowledge_one_bit_of_the_source_word() {
    for index in 0..8 {
        assert_eq!(transfer::acknowledge(index), Ok(1 << index));
        assert_eq!(
            transfer::acknowledge_offset(index),
            transfer::management_clear_offset()
        );
    }
    for index in 0..16 {
        let vector = 8 + index;
        assert_eq!(transfer::acknowledge(vector), Ok(1 << (index + 8)));
        assert_eq!(
            transfer::acknowledge_offset(vector),
            transfer::management_clear_offset()
        );
    }
    assert_eq!(transfer::acknowledge(23), Ok(0x0080_0000));
}

#[test]
fn no_acknowledgement_this_driver_produces_reaches_an_uncontracted_source() {
    for vector in 0..MSI_VECTORS {
        let mask = transfer::acknowledge(vector).expect("a mask");
        assert_eq!(
            mask & 0xff00_0000,
            0,
            "vector {vector} must leave bits 24-31 standing"
        );
    }
    assert_eq!(
        transfer::acknowledge(MSI_VECTORS),
        Err(Refusal::Uncontracted)
    );
    assert_eq!(
        transfer::acknowledge_offset(MSI_VECTORS),
        Err(Refusal::Uncontracted)
    );
}

#[test]
fn an_uncontracted_source_is_reported_and_never_cleared() {
    assert_eq!(transfer::uncontracted_sources(0), 0);
    assert_eq!(transfer::uncontracted_sources(0x00ff_ffff), 0);
    assert_eq!(transfer::uncontracted_sources(0xff00_0000), 0xff);
    assert_eq!(transfer::uncontracted_sources(0x0100_0000), 1);
}

#[test]
fn the_interrupt_words_split_into_the_fields_the_record_declares() {
    assert_eq!(transfer::ended_channels(0x0000_ff0f), 0x0f);
    assert_eq!(transfer::errored_channels(0x0000_ff0f), 0xff);
    assert_eq!(transfer::dma_requests(0xffff_ffff), 0xffff);
    assert_eq!(transfer::element_sources(0x00ff_ff0f), 0x0f);
    assert_eq!(transfer::doorbell_sources(0x00ff_ff0f), 0xffff);
}

#[test]
fn one_channel_mask_moves_while_every_other_bit_stands() {
    assert_eq!(transfer::interrupt_mask(0, 0, true, true), Ok(0x0000_0101));
    assert_eq!(transfer::interrupt_mask(0, 0x0101, false, false), Ok(0));
    assert_eq!(
        transfer::interrupt_mask(0, 0xffff_ffff, false, false),
        Ok(0xffff_fefe),
        "every bit but channel zero's pair stands"
    );
    assert_eq!(transfer::interrupt_mask(7, 0, true, false), Ok(0x0000_0080));
    assert_eq!(transfer::interrupt_mask(7, 0, false, true), Ok(0x0000_8000));
    assert_eq!(
        transfer::interrupt_mask(8, 0, true, true),
        Err(Refusal::Channel)
    );
}

#[test]
fn a_bridge_version_word_names_the_bridge_this_contract_describes() {
    assert!(transfer::recognized(0x511 << 12));
    assert!(transfer::recognized((0x511 << 12) | 0x0f00_0abc));
    assert!(!transfer::recognized(0x512 << 12));
    assert!(!transfer::recognized(0));
}

#[test]
fn a_ring_is_built_only_over_a_region_the_controller_can_read() {
    let mut slots = Slots([0; 256]);
    // SAFETY: the region is this function's, stays alive for the whole test,
    // and the bus address stands for one the kernel half would supply.
    let ring = unsafe { Ring::new(slots.0.as_mut_ptr(), 8, 0x4000) };
    assert!(ring.is_ok());
    // SAFETY: as above.
    assert_eq!(
        unsafe { Ring::new(core::ptr::null_mut(), 8, 0x4000) }.err(),
        Some(Refusal::Pointer)
    );
    // SAFETY: as above.
    assert_eq!(
        unsafe { Ring::new(slots.0.as_mut_ptr(), 7, 0x4000) }.err(),
        Some(Refusal::Field),
        "a capacity that is not a power of two cannot mask"
    );
    // SAFETY: as above.
    assert_eq!(
        unsafe { Ring::new(slots.0.as_mut_ptr(), 0, 0x4000) }.err(),
        Some(Refusal::NoRoom)
    );
    // SAFETY: as above.
    assert_eq!(
        unsafe {
            Ring::new(slots.0.as_mut_ptr(), MAX_RING_DESCRIPTORS * 2, 0x4000)
        }
        .err(),
        Some(Refusal::NoRoom)
    );
    // SAFETY: as above.
    assert_eq!(
        unsafe { Ring::new(slots.0.as_mut_ptr(), 8, 0x4010) }.err(),
        Some(Refusal::Alignment)
    );
    // SAFETY: as above.
    assert_eq!(
        unsafe { Ring::new(slots.0.as_mut_ptr(), 8, ADDRESS_LIMIT - 32) }.err(),
        Some(Refusal::Address)
    );
}

#[test]
fn a_ring_slot_stands_a_descriptor_above_the_one_before_it() {
    let mut slots = Slots([0; 256]);
    // SAFETY: the region is this function's and stays alive for the test.
    let ring =
        unsafe { Ring::new(slots.0.as_mut_ptr(), 8, 0x4000) }.expect("a ring");
    assert_eq!(ring.capacity(), 8);
    assert_eq!(ring.list(), 0x4000);
    for index in 0..8 {
        let expected = 0x4000 + u64::try_from(index * 32).expect("an offset");
        assert_eq!(ring.slot_address(index), Ok(expected));
    }
    assert_eq!(ring.slot_address(8), Err(Refusal::NoRoom));
}

#[test]
fn a_push_fills_one_slot_and_a_drain_consumes_exactly_the_written_back_ones() {
    let mut slots = Slots([0; 256]);
    // SAFETY: the region is this function's and stays alive for the test.
    let mut ring =
        unsafe { Ring::new(slots.0.as_mut_ptr(), 8, 0x4000) }.expect("a ring");
    assert_eq!(ring.outstanding(), 0);
    assert_eq!(ring.free(), 8);
    // SAFETY: the region stays writable and no other context holds it.
    let index = unsafe { ring.push(to_device(0x1000, 0x2000, 0x100, 0)) };
    assert_eq!(index, Ok(0));
    assert_eq!(ring.outstanding(), 1);
    assert_eq!(ring.free(), 7);

    // The slot carries the descriptor the transfer names.
    assert_eq!(word(&slots.0, 4), 0x0001_0031);
    assert_eq!(wide(&slots.0, 16), 0x1000);
    assert_eq!(wide(&slots.0, 24), 0x2000);

    // Nothing is complete until the controller writes a status word back.
    // SAFETY: the region stays readable and no other context holds it.
    assert_eq!(unsafe { ring.drain() }, 0);
    assert_eq!(ring.outstanding(), 1);

    // A controller that finished the descriptor leaves a nonzero status word
    // in the slot it owns. This write stands for that controller: it proves
    // the ring's bookkeeping and claims nothing about a hardware transfer.
    slots.0[0] = 1;
    // SAFETY: as above.
    assert_eq!(unsafe { ring.drain() }, 1);
    assert_eq!(ring.outstanding(), 0);
    // SAFETY: as above.
    assert_eq!(unsafe { ring.drain() }, 0);

    // SAFETY: the controller no longer owns the slot.
    assert_eq!(unsafe { ring.clear(0) }, Ok(()));
    assert_eq!(slots.0[0], 0);
    // SAFETY: as above.
    assert_eq!(unsafe { ring.clear(8) }, Err(Refusal::NoRoom));
}

#[test]
fn a_full_ring_refuses_one_more_descriptor() {
    let mut slots = Slots([0; 256]);
    // SAFETY: the region is this function's and stays alive for the test.
    let mut ring =
        unsafe { Ring::new(slots.0.as_mut_ptr(), 8, 0x4000) }.expect("a ring");
    for index in 0..8 {
        // SAFETY: the region stays writable and no other context holds it.
        assert_eq!(
            unsafe { ring.push(to_device(0x1000, 0x2000, 0x100, 0)) },
            Ok(index)
        );
    }
    assert_eq!(ring.free(), 0);
    // SAFETY: as above.
    assert_eq!(
        unsafe { ring.push(to_device(0x1000, 0x2000, 0x100, 0)) },
        Err(Refusal::NoRoom)
    );
}

#[test]
fn a_chain_links_each_slot_to_the_one_that_follows_it() {
    let mut slots = Slots([0; 256]);
    // SAFETY: the region is this function's and stays alive for the test.
    let mut ring =
        unsafe { Ring::new(slots.0.as_mut_ptr(), 8, 0x4000) }.expect("a ring");
    let chain = [
        to_device(0x1000, 0x2000, 0x100, 0),
        to_device(0x1100, 0x2100, 0x100, 0),
        to_device(0x1200, 0x2200, 0x100, 0),
    ];
    // SAFETY: the region stays writable and no other context holds it.
    let first = unsafe { ring.push_chain(&chain) };
    assert_eq!(first, Ok(0));
    assert_eq!(ring.outstanding(), 3);

    // The first two slots point at their successors and stay ready; the last
    // ends the chain and stops at length.
    assert_eq!(
        wide(&slots.0, 8) & !0x1f,
        0x4020,
        "slot zero links to slot one"
    );
    assert_eq!((wide(&slots.0, 8) >> 4) & 1, 1);
    assert_eq!(
        wide(&slots.0, 40) & !0x1f,
        0x4040,
        "slot one links to slot two"
    );
    assert_eq!(wide(&slots.0, 72) & !0x1f, 0, "slot two ends the chain");
    assert_eq!((wide(&slots.0, 72) >> 4) & 1, 0);
    assert_eq!(wide(&slots.0, 72) & 0xf, 0b1010);
}

#[test]
fn a_chain_longer_than_the_free_slots_leaves_the_ring_as_it_stood() {
    let mut slots = Slots([0; 256]);
    // SAFETY: the region is this function's and stays alive for the test.
    let mut ring =
        unsafe { Ring::new(slots.0.as_mut_ptr(), 8, 0x4000) }.expect("a ring");
    let chain = [to_device(0x1000, 0x2000, 0x100, 0); 9];
    // SAFETY: the region stays writable and no other context holds it.
    assert_eq!(unsafe { ring.push_chain(&chain) }, Err(Refusal::NoRoom));
    assert_eq!(ring.outstanding(), 0);
    // SAFETY: as above.
    assert_eq!(unsafe { ring.push_chain(&[]) }, Err(Refusal::Length));
    assert_eq!(ring.outstanding(), 0);
}

#[test]
fn a_refused_chain_writes_no_slot() {
    let mut slots = Slots([0; 256]);
    // SAFETY: the region is this function's and stays alive for the test.
    let mut ring =
        unsafe { Ring::new(slots.0.as_mut_ptr(), 8, 0x4000) }.expect("a ring");
    let chain = [
        to_device(0x1000, 0x2000, 0x100, 0),
        to_device(0x1100, 0x2100, 0, 0),
    ];
    // SAFETY: the region stays writable and no other context holds it.
    assert_eq!(unsafe { ring.push_chain(&chain) }, Err(Refusal::Length));
    assert_eq!(ring.outstanding(), 0);
    assert!(
        slots.0.iter().all(|byte| *byte == 0),
        "a chain is admitted whole or not at all"
    );
}

#[test]
fn a_ring_answers_the_start_plan_request_of_its_own_chain() {
    let mut slots = Slots([0; 256]);
    // SAFETY: the region is this function's and stays alive for the test.
    let ring =
        unsafe { Ring::new(slots.0.as_mut_ptr(), 8, 0x4000) }.expect("a ring");
    let request = ring
        .request(0, Direction::ToDevice, 0, 0x300)
        .expect("a request");
    assert_eq!(request.list, 0x4000);
    assert_eq!(request.value(6), Ok(0x300));
    assert_eq!(request.value(7), Ok(COMBINED_START));
    assert_eq!(
        ring.request(0, Direction::ToDevice, 0, 0).err(),
        Some(Refusal::Length)
    );
    assert_eq!(
        ring.request(8, Direction::ToDevice, 0, 0x300).err(),
        Some(Refusal::Channel)
    );
    assert_eq!(
        ring.request(0, Direction::ToDevice, 8, 0x300).err(),
        Some(Refusal::NoRoom)
    );
}

#[test]
fn every_refusal_carries_one_errno_and_one_contract_text() {
    let refusals = [
        Refusal::Channel,
        Refusal::Vector,
        Refusal::Field,
        Refusal::Length,
        Refusal::Alignment,
        Refusal::Address,
        Refusal::NoRoom,
        Refusal::Pointer,
        Refusal::Running,
        Refusal::Error,
        Refusal::Canceled,
        Refusal::Timeout,
        Refusal::Uncontracted,
        Refusal::Unattached,
    ];
    for refusal in refusals {
        assert!(refusal.code() < 0, "{refusal:?} carries a negative errno");
        assert!(
            !refusal.contract().is_empty(),
            "{refusal:?} names a contract"
        );
        let recovered = Refusal::from_code(refusal.code());
        assert!(recovered.is_some(), "{refusal:?} is named by its own errno");
        assert_eq!(
            recovered.expect("a refusal").code(),
            refusal.code(),
            "{refusal:?} recovers an errno of the same value"
        );
    }
    assert_eq!(Refusal::Running.code(), -16);
    assert_eq!(Refusal::Address.code(), -75);
    assert_eq!(Refusal::Timeout.code(), -110);
    assert_eq!(Refusal::Canceled.code(), -125);
    assert_eq!(Refusal::Uncontracted.code(), -6);
    assert_eq!(Refusal::from_code(-1), None);
}

#[test]
fn a_refusal_carries_into_the_crate_wide_vocabulary_without_losing_its_name() {
    let answer = transfer::answer(transfer::channel_offset(8));
    assert_eq!(
        answer.err().map(|unserved| unserved.contract()),
        Some(Refusal::Channel.contract())
    );
    assert_eq!(transfer::channels(), Ok(8));
    assert!(transfer::submit(8, 1).is_err());
    assert_eq!(transfer::complete(0, 1, 1), Ok(1));
}
