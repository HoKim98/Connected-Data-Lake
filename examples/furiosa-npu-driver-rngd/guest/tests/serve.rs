//! Host tests for the serve module.
//!
//! Every test owns its own cards and its own process numbers, because the
//! card table is one table for the whole driver and the harness runs tests
//! in one process. A test therefore asserts facts about the cards it
//! registered and never about the table as a whole.

use furiosa_npu_driver_rngd_guest::serve::{
    self, CARDS, DISPLACEMENT, DRAM_BASE, DRAM_SIZE, ELEMENTS, Group,
    PEER_MEMORY_BAR, PEER_MEMORY_OFFSET, PEER_QUEUE_BAR, PEERS, Refusal,
    WINDOW_BASE, WINDOW_KIND, WINDOW_SIZE,
};
use furiosa_npu_driver_rngd_guest::transfer::Direction;

/// The geometry `runtime.rs` sends, spelled the way it spells it.
const RUNTIME_BASE: u64 = 0xc020000000;
const RUNTIME_SIZE: u64 = (48 << 30) - (512 << 20);

fn name(group: Group) -> String {
    let mut buffer = [0_u8; 8];
    let written = group.node_name(&mut buffer).expect("a node name");
    String::from_utf8(buffer[..written].to_vec()).expect("ascii")
}

#[test]
fn window_reproduces_the_runtime_request_for_one_element() {
    serve::register(0, ELEMENTS).expect("a card");
    let window = serve::window(0, 1).expect("a window");
    assert_eq!(window.kind, 0);
    assert_eq!(window.pe_ids, 1);
    assert_eq!(window.base, RUNTIME_BASE);
    assert_eq!(window.size, RUNTIME_SIZE);
    assert_eq!(window.kind, WINDOW_KIND);
    assert_eq!(window.base, WINDOW_BASE);
    assert_eq!(window.size, WINDOW_SIZE);
}

#[test]
fn the_window_field_is_a_mask_and_eight_elements_spell_it_as_255() {
    serve::register(1, ELEMENTS).expect("a card");
    let one = serve::window(1, 1).expect("a window");
    let all = serve::window(1, 0xff).expect("a window");
    assert_eq!(all.pe_ids, 0xff);
    assert_eq!(all.base, one.base);
    assert_eq!(all.size, one.size);

    // The literal eight names element three alone, which is why a count
    // read of this field is wrong.
    let eight = serve::window(1, 8).expect("a window");
    assert_eq!(eight.pe_ids, 8);
    assert_eq!(u32::from(eight.pe_ids).count_ones(), 1);
    assert_eq!(u32::from(eight.pe_ids).trailing_zeros(), 3);

    // A mask naming an element the card does not carry is refused.
    assert!(matches!(serve::window(1, 0x100), Err(Refusal::Invalid(_))));
    assert!(matches!(serve::window(1, 0), Err(Refusal::Invalid(_))));
}

#[test]
fn the_window_covers_the_aperture_above_the_firmware_reservation() {
    serve::register(2, ELEMENTS).expect("a card");
    let window = serve::window(2, 0xff).expect("a window");
    assert!(window.admissible());
    assert_eq!(window.base + window.size, DRAM_BASE + DRAM_SIZE);
    assert_eq!(window.base % 4096, 0);
    assert_eq!(window.size % 4096, 0);
    assert!(window.base < (1_u64 << 40));
    assert!(window.size < (1_u64 << 40));
    assert_eq!(window.base - DRAM_BASE, 512 << 20);
}

#[test]
fn a_full_card_answers_five_default_nodes() {
    let free = (1_u32 << ELEMENTS) - 1;
    let mut left = free;
    let mut wanted = ELEMENTS;
    let mut groups = Vec::new();
    while let Some(group) = serve::next_group(7, left, wanted) {
        left &= !group.mask();
        wanted -= group.count;
        groups.push(group);
    }
    assert_eq!(wanted, 0);
    assert_eq!(groups.len(), 5);
    let shapes: Vec<(usize, usize)> =
        groups.iter().map(|g| (g.lead, g.count)).collect();
    assert_eq!(shapes, vec![(0, 4), (4, 1), (5, 1), (6, 1), (7, 1)]);
    for group in &groups {
        assert!(group.aligned());
        assert!(group.default_node());
    }
    let names: Vec<String> = groups.iter().copied().map(name).collect();
    assert_eq!(names, vec!["pe0-3", "pe4", "pe5", "pe6", "pe7"]);
}

#[test]
fn a_pair_answers_the_observed_fusion_node() {
    let group = serve::next_group(0, 0xff, 2).expect("a group");
    assert_eq!((group.lead, group.count), (0, 2));
    assert_eq!(name(group), "pe0-1");
    assert_eq!(group.mask(), 0b11);
    let single = serve::next_group(0, 0b1000_0000, 4).expect("a group");
    assert_eq!((single.lead, single.count), (7, 1));
    assert_eq!(name(single), "pe7");
}

#[test]
fn a_fused_group_above_element_three_has_no_default_node() {
    let group = Group {
        chip: 0,
        lead: 4,
        count: 4,
    };
    assert!(group.aligned());
    assert!(!group.default_node());
    // The allocator never emits it, so a card's upper half is claimed one
    // element at a time.
    assert_eq!(serve::next_group(0, 0xf0, 4).map(|g| g.count), Some(1));
}

#[test]
fn one_card_claims_eight_elements_as_five_groups() {
    serve::register(3, ELEMENTS).expect("a card");
    let span = serve::claim_span(&[3], ELEMENTS, 1003).expect("a span");
    assert_eq!(span.cards, 1);
    assert_eq!(span.groups, 5);
    assert_eq!(span.elements, ELEMENTS);
    assert_eq!(serve::span_mask(3, 1003).expect("a mask"), 0xff);
    assert_eq!(serve::span_groups(3, 1003).expect("groups"), 5);
    assert_eq!(serve::free(3).expect("free"), 0);

    // A second caller sees a refusal naming the elements left.
    assert_eq!(serve::claim_span(&[3], 1, 2003), Err(Refusal::Busy(0)));
    assert_eq!(serve::span_mask(3, 2003).expect("a mask"), 0);

    assert_eq!(serve::release_span(1003).expect("released"), ELEMENTS);
    assert_eq!(serve::free(3).expect("free"), 0xff);
}

#[test]
fn four_cards_claim_thirty_two_elements_as_twenty_groups() {
    for chip in [4, 5, 6, 8] {
        serve::register(chip, ELEMENTS).expect("a card");
    }
    let chips = [4, 5, 6, 8];
    let span = serve::claim_span(&chips, 32, 1004).expect("a span");
    assert_eq!(span.cards, 4);
    assert_eq!(span.elements, 32);
    assert_eq!(span.groups, 20);
    for chip in chips {
        assert_eq!(serve::span_mask(chip, 1004).expect("a mask"), 0xff);
        assert_eq!(serve::span_groups(chip, 1004).expect("groups"), 5);
        assert_eq!(name(serve::span_group(chip, 1004, 0).expect("g")), "pe0-3");
        assert_eq!(name(serve::span_group(chip, 1004, 4).expect("g")), "pe7");
    }
    assert_eq!(serve::release_span(1004).expect("released"), 32);
    for chip in chips {
        assert_eq!(serve::free(chip).expect("free"), 0xff);
    }
}

#[test]
fn a_span_that_cannot_complete_takes_nothing() {
    serve::register(9, ELEMENTS).expect("a card");
    assert_eq!(
        serve::claim_span(&[9], ELEMENTS + 1, 1009),
        Err(Refusal::Busy(ELEMENTS))
    );
    assert_eq!(serve::free(9).expect("free"), 0xff);
    assert_eq!(serve::span_mask(9, 1009).expect("a mask"), 0);
}

#[test]
fn a_claim_refuses_a_repeated_card_and_process_zero() {
    serve::register(10, ELEMENTS).expect("a card");
    assert!(matches!(
        serve::claim_span(&[10, 10], 2, 1010),
        Err(Refusal::Invalid(_))
    ));
    assert!(matches!(
        serve::claim_span(&[10], 2, 0),
        Err(Refusal::Invalid(_))
    ));
    assert!(matches!(
        serve::claim_span(&[10], 0, 1010),
        Err(Refusal::Invalid(_))
    ));
    assert_eq!(serve::free(10).expect("free"), 0xff);
}

#[test]
fn firmware_stages_once_for_every_element_its_mask_names() {
    serve::register(11, ELEMENTS).expect("a card");
    let base = 0x00c0_0000_0000;
    let size = 0x2000_0000;
    serve::firmware_region(11, base, size).expect("a region");
    let slot = size / 8;
    assert_eq!(serve::staging_address(11, 0b1).expect("an address"), base);
    assert_eq!(
        serve::staging_address(11, 0b1_0000).expect("an address"),
        base + slot * 4
    );
    // The lowest element of the mask selects the slot.
    assert_eq!(
        serve::staging_address(11, 0b1111).expect("an address"),
        base
    );

    let image = [0xa5_u8; 64];
    assert_eq!(
        serve::stage_firmware(11, 0b1111, &image).expect("staged"),
        image.len()
    );
    for element in 0..4 {
        let staged = serve::staged(11, element).expect("an image");
        assert_eq!(staged.address, base);
        assert_eq!(staged.size, image.len());
    }
    assert!(matches!(serve::staged(11, 4), Err(Refusal::Invalid(_))));

    // An empty image and an image past one slot are refused.
    assert!(matches!(
        serve::stage_firmware(11, 0b1, &[]),
        Err(Refusal::Invalid(_))
    ));
    let large = vec![0_u8; usize::try_from(slot).expect("a slot") + 1];
    assert!(matches!(
        serve::stage_firmware(11, 0b1, &large),
        Err(Refusal::Invalid(_))
    ));
}

#[test]
fn firmware_is_refused_while_an_element_it_names_is_held() {
    serve::register(12, ELEMENTS).expect("a card");
    serve::firmware_region(12, 0x00c0_0000_0000, 0x2000_0000).expect("region");
    serve::claim_span(&[12], 1, 1012).expect("a span");
    let image = [0x5a_u8; 32];
    assert!(matches!(
        serve::stage_firmware(12, 0b1, &image),
        Err(Refusal::Busy(_))
    ));
    // An element the claim did not take still accepts an image.
    assert_eq!(
        serve::stage_firmware(12, 0b1000_0000, &image).expect("staged"),
        image.len()
    );
    assert_eq!(serve::release_span(1012).expect("released"), 1);
    assert_eq!(
        serve::stage_firmware(12, 0b1, &image).expect("staged"),
        image.len()
    );
}

#[test]
fn a_programmed_window_reads_back_with_its_mask() {
    serve::register(13, ELEMENTS).expect("a card");
    assert!(matches!(serve::programmed(13), Err(Refusal::Invalid(_))));
    let window = serve::window(13, 0xff).expect("a window");
    serve::program_window(13, window).expect("programmed");
    let read = serve::programmed(13).expect("a window");
    assert_eq!(read, window);
    assert_eq!(read.pe_ids, 0xff);
    assert_eq!(read.base, RUNTIME_BASE);
    assert_eq!(read.size, RUNTIME_SIZE);
}

#[test]
fn a_peer_group_sorts_its_members_and_maps_two_regions_each() {
    for chip in [14, 15] {
        serve::register(chip, ELEMENTS).expect("a card");
    }
    // Chips 4, 5, 6 and 8 are registered by another test in this harness,
    // so this group uses only cards this test owns plus one it registered.
    assert!(matches!(
        serve::form_group(14, &[14]),
        Err(Refusal::Invalid(_))
    ));
    assert!(matches!(
        serve::form_group(14, &[15, 15]),
        Err(Refusal::Invalid(_))
    ));
    assert_eq!(serve::form_group(14, &[15]).expect("a group"), 1);
    assert_eq!(serve::group_members(14).expect("members"), 2);
    assert_eq!(serve::local_place(14).expect("a place"), 0);
    let peer = serve::peer(14, 0).expect("a peer");
    assert_eq!(peer.chip, 15);
    assert_eq!(peer.vid, 1);
    assert_eq!(peer.queue.bar, PEER_QUEUE_BAR);
    assert_eq!(peer.queue.offset, 0);
    assert_eq!(peer.queue.size, 4 << 30);
    assert_eq!(peer.memory.bar, PEER_MEMORY_BAR);
    assert_eq!(peer.memory.offset, PEER_MEMORY_OFFSET);
    assert_eq!(peer.memory.size, DRAM_SIZE - (512 << 20));
    assert!(matches!(serve::peer(14, 1), Err(Refusal::Invalid(_))));

    // The local card takes its place in the sorted order, so a card of a
    // higher index answers a higher place.
    assert_eq!(serve::form_group(15, &[14]).expect("a group"), 1);
    assert_eq!(serve::local_place(15).expect("a place"), 1);
    assert_eq!(serve::peer(15, 0).expect("a peer").vid, 0);
}

#[test]
fn a_group_refuses_more_peers_than_it_carries() {
    let peers: Vec<u32> = (0..u32::try_from(PEERS + 1).expect("peers"))
        .map(|index| index + 100)
        .collect();
    assert!(matches!(
        serve::form_group(0, &peers),
        Err(Refusal::Invalid(_))
    ));
}

#[test]
fn a_device_address_reaches_its_transfer_address() {
    assert_eq!(
        serve::transfer_address(WINDOW_BASE - DISPLACEMENT).expect("moved"),
        WINDOW_BASE
    );
    assert_eq!(
        serve::transfer_address(DRAM_BASE + DRAM_SIZE - DISPLACEMENT - 1)
            .expect("moved"),
        DRAM_BASE + DRAM_SIZE - 1
    );
    assert!(matches!(
        serve::transfer_address(WINDOW_BASE - DISPLACEMENT - 1),
        Err(Refusal::Invalid(_))
    ));
    assert!(matches!(
        serve::transfer_address(DRAM_BASE + DRAM_SIZE),
        Err(Refusal::Invalid(_))
    ));
    assert!(matches!(
        serve::transfer_address(u64::MAX),
        Err(Refusal::Invalid(_))
    ));
}

#[test]
fn a_span_spreads_its_groups_over_the_channels() {
    assert_eq!(serve::channel(0, 8).expect("a channel"), 0);
    assert_eq!(serve::channel(7, 8).expect("a channel"), 7);
    assert_eq!(serve::channel(8, 8).expect("a channel"), 0);
    assert_eq!(serve::channel(19, 8).expect("a channel"), 3);
    assert!(matches!(serve::channel(0, 0), Err(Refusal::Invalid(_))));
}

#[test]
fn submission_refuses_a_group_no_process_holds() {
    serve::register(6, ELEMENTS).expect("a card");
    let mut descriptor = [0_u8; 32];
    let refusal = serve::submit(
        6,
        7006,
        0,
        Direction::ToDevice,
        0x1000,
        WINDOW_BASE - DISPLACEMENT,
        64,
        &mut descriptor,
    );
    assert!(matches!(refusal, Err(Refusal::Invalid(_))));
    let refusal = serve::complete(6, 7006, 0, 0, 1);
    assert!(matches!(refusal, Err(Refusal::Invalid(_))));
}

#[test]
fn submission_refuses_an_address_outside_the_window() {
    serve::register(5, ELEMENTS).expect("a card");
    serve::claim_span(&[5], 1, 1005).expect("a span");
    let mut descriptor = [0_u8; 32];
    let refusal = serve::submit(
        5,
        1005,
        0,
        Direction::ToDevice,
        0x1000,
        0,
        64,
        &mut descriptor,
    );
    assert!(matches!(refusal, Err(Refusal::Invalid(_))));
    let refusal = serve::submit(
        5,
        1005,
        0,
        Direction::ToDevice,
        0x1000,
        WINDOW_BASE - DISPLACEMENT,
        0,
        &mut descriptor,
    );
    assert!(matches!(refusal, Err(Refusal::Invalid(_))));

    // A held group with an address inside the window reaches the transfer
    // module, so the answer is that module's and never this module's.
    let answer = serve::submit(
        5,
        1005,
        0,
        Direction::ToDevice,
        0x1000,
        WINDOW_BASE - DISPLACEMENT,
        64,
        &mut descriptor,
    );
    assert!(matches!(answer, Ok(_) | Err(Refusal::Unserved(_))));
    serve::release_span(1005).expect("released");
}

#[test]
fn the_card_table_holds_every_registered_card() {
    serve::register(4, ELEMENTS).expect("a card");
    let count = serve::cards().expect("a count");
    assert!(count >= 1);
    assert!(count <= CARDS);
    let mut found = false;
    for position in 0..count {
        let card = serve::card(position).expect("a card");
        assert_eq!(card.elements, ELEMENTS);
        if card.chip == 4 {
            found = true;
        }
    }
    assert!(found);
    assert!(matches!(serve::card(CARDS), Err(Refusal::Invalid(_))));
    assert!(matches!(
        serve::register(u32::try_from(CARDS).expect("cards"), ELEMENTS),
        Err(Refusal::Invalid(_))
    ));
    assert!(matches!(
        serve::register(4, ELEMENTS + 1),
        Err(Refusal::Invalid(_))
    ));
}

#[test]
fn an_unregistered_card_answers_no_contract() {
    assert!(matches!(
        serve::window(u32::try_from(CARDS).expect("cards") + 1, 1),
        Err(Refusal::Invalid(_))
    ));
    assert!(matches!(
        serve::claim_span(&[u32::try_from(CARDS).expect("cards")], 1, 4242),
        Err(Refusal::Invalid(_))
    ));
}
