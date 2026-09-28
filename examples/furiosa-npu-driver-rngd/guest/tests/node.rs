//! The node contract, checked without a device and without a kernel.
//!
//! Every rule here is the rule the kernel half applies, because the kernel
//! half holds no arithmetic of its own: it reads a page offset and a length
//! out of the mapping the kernel handed it, asks this crate what that node
//! admits, and maps exactly that. A rule that holds here is the rule a vendor
//! client meets.
//!
//! Each test uses a function index of its own, so the element bitmaps the
//! tests claim never meet.

use furiosa_npu_driver_rngd_guest::node::{
    self, ADMITTED, ALLOCATION_STATUS_BYTES, CLASS_CHANNEL, CLASS_MANAGEMENT,
    DIRECTORY, HELD, NO_ADDRESS, NO_COMMAND, NO_OPERATION, NODES, OUTSIDE,
    PREFIX, Role,
};

/// The suffix of every node, in publication order.
const SUFFIXES: [&str; NODES] = [
    "mgmt", "bar0", "bar2", "bar4", "ch0", "ch1", "ch2", "ch3", "ch4", "ch5",
    "ch6", "ch7", "ch0r", "ch1r", "ch2r", "ch3r", "ch4r", "ch5r", "ch6r",
    "ch7r", "dmar", "p2pmem", "pe0", "pe1", "pe2", "pe3", "pe4", "pe5", "pe6",
    "pe7", "pe0-1", "pe0-3", "pe4-7",
];

fn index_of(suffix: &str) -> usize {
    SUFFIXES
        .iter()
        .position(|name| *name == suffix)
        .expect("the table carries every suffix this test names")
}

fn name(chip: u32, index: usize) -> String {
    let mut buffer = [0u8; 64];
    // SAFETY: `buffer` holds sixty-four writable bytes and the call is given
    // that capacity.
    let written = unsafe {
        node::rngd_node_name(chip, index, buffer.as_mut_ptr(), buffer.len())
    };
    assert!(written > 0, "the name is written, not refused: {written}");
    let written =
        usize::try_from(written).expect("a written count fits a size");
    String::from_utf8(buffer[..written].to_vec()).expect("the name is text")
}

#[test]
fn the_table_carries_thirty_two_nodes_in_a_stated_order() {
    assert_eq!(node::TABLE.len(), NODES);
    for (index, suffix) in SUFFIXES.iter().enumerate() {
        let node = node::node(index)
            .expect("every index below the count names a node");
        assert_eq!(node.suffix, *suffix, "node {index} carries its own suffix");
    }
    assert_eq!(node::count_nodes(0), Ok(NODES));
    assert_eq!(
        node::count_nodes(8).map_err(|refusal| refusal.code()),
        Err(NO_ADDRESS),
        "a function index above the span this driver carries has no table"
    );
}

#[test]
fn every_node_carries_the_class_the_vendor_registers_it_under() {
    for (index, suffix) in SUFFIXES.iter().enumerate() {
        let node = node::node(index).expect("the index names a node");
        let expected = if suffix.starts_with("ch") {
            CLASS_CHANNEL
        } else {
            CLASS_MANAGEMENT
        };
        assert_eq!(node.role.class(), expected, "{suffix} is in one class");
    }
    assert_eq!(CLASS_MANAGEMENT, "rngd_mgmt");
    assert_eq!(CLASS_CHANNEL, "rngd_pdma");
    assert_eq!(DIRECTORY, "/dev/rngd");
    assert_eq!(PREFIX, "rngd!npu");
}

#[test]
fn a_name_is_the_prefix_the_index_and_the_suffix() {
    assert_eq!(name(0, index_of("mgmt")), "rngd!npu0mgmt");
    assert_eq!(name(1, index_of("bar4")), "rngd!npu1bar4");
    assert_eq!(name(2, index_of("ch7r")), "rngd!npu2ch7r");
    assert_eq!(name(3, index_of("pe0-3")), "rngd!npu3pe0-3");
    assert_eq!(name(7, index_of("p2pmem")), "rngd!npu7p2pmem");
}

#[test]
fn a_bar_mapping_is_bounded_by_the_resource_behind_it() {
    let index = index_of("bar0");
    let extent = 0x4002_3000;
    assert_eq!(node::admit(index, extent, 0, extent), Ok(extent));
    assert_eq!(node::admit(index, extent, 0x4000_0000, 0x4000), Ok(0x4000));
    assert_eq!(
        node::admit(index, extent, extent, 1).map_err(|refusal| refusal.code()),
        Err(OUTSIDE),
        "a mapping that starts at the end of the region carries nothing"
    );
    assert_eq!(
        node::admit(index, extent, extent + 1, 0)
            .map_err(|refusal| refusal.code()),
        Err(OUTSIDE),
        "an offset past the end of the region is refused"
    );
    assert_eq!(
        node::admit(index, extent, extent - 0x1000, 0x2000)
            .map_err(|refusal| refusal.code()),
        Err(OUTSIDE),
        "a length longer than what remains after the offset is refused"
    );
}

#[test]
fn an_element_mapping_is_one_allocation_status_page_at_offset_zero() {
    let index = index_of("pe0");
    let page = furiosa_npu_driver_rngd_guest::PAGE;
    let page = u64::try_from(page).expect("a page size fits an address");
    assert!(ALLOCATION_STATUS_BYTES <= page);
    assert_eq!(node::admit(index, 0, 0, page), Ok(page));
    assert_eq!(
        node::admit(index, 0, page, page).map_err(|refusal| refusal.code()),
        Err(OUTSIDE),
        "the vendor admits page offset zero alone"
    );
    assert_eq!(
        node::admit(index, 0, 0, page * 2).map_err(|refusal| refusal.code()),
        Err(OUTSIDE),
        "the vendor admits exactly the page-aligned allocation status"
    );
}

#[test]
fn a_node_with_no_mmap_answers_that_it_carries_none() {
    for suffix in ["ch0", "ch7", "ch0r", "ch7r", "dmar"] {
        let index = index_of(suffix);
        assert_eq!(
            node::admit(index, 0, 0, 4096).map_err(|refusal| refusal.code()),
            Err(NO_OPERATION),
            "{suffix} carries no mmap in the vendor file operations"
        );
    }
}

#[test]
fn the_management_mapping_is_refused_because_its_selector_is_unrecorded() {
    let index = index_of("mgmt");
    assert_eq!(
        node::admit(index, 0x4002_3000, 0, 4096)
            .map_err(|refusal| refusal.code()),
        Err(OUTSIDE),
        "the vendor resolves a BAR from the page offset by a rule no record carries"
    );
}

#[test]
fn a_channel_refuses_a_non_blocking_opener_and_admits_a_blocking_one() {
    let chip = 1;
    node::withdraw(chip).expect("the function index is inside the span");
    let channel = index_of("ch0");
    assert_eq!(
        node::open(chip, channel, true).map_err(|refusal| refusal.code()),
        Err(OUTSIDE),
        "the vendor prints O_NONBLOCK is not supported and refuses the open"
    );
    assert_eq!(node::open(chip, channel, false), Ok(()));
    assert_eq!(node::openers(chip, channel), Ok(1));
    assert_eq!(node::release(chip, channel), Ok(0));
    for suffix in ["mgmt", "bar0", "dmar", "p2pmem", "pe0"] {
        let index = index_of(suffix);
        assert_eq!(
            node::open(chip, index, true),
            Ok(()),
            "{suffix} ignores O_NONBLOCK, as the vendor does"
        );
        assert_eq!(node::release(chip, index), Ok(0));
    }
}

#[test]
fn the_mapping_node_admits_a_second_opener_and_counts_it() {
    let chip = 2;
    node::withdraw(chip).expect("the function index is inside the span");
    let dmar = index_of("dmar");
    assert_eq!(node::open(chip, dmar, false), Ok(()));
    assert_eq!(
        node::open(chip, dmar, false),
        Ok(()),
        "the vendor open is an atomic increment that refuses nobody"
    );
    assert_eq!(node::openers(chip, dmar), Ok(2));
    assert_eq!(node::release(chip, dmar), Ok(1));
    assert_eq!(
        node::release(chip, dmar),
        Ok(0),
        "the last release is the one that drops the peer group"
    );
}

#[test]
fn an_element_node_admits_one_opener_and_a_fusion_node_takes_every_element_it_covers()
 {
    let chip = 3;
    node::withdraw(chip).expect("the function index is inside the span");
    let pe0 = index_of("pe0");
    let pe1 = index_of("pe1");
    let pe4 = index_of("pe4");
    let fusion = index_of("pe0-1");
    let wide = index_of("pe0-3");

    assert_eq!(node::open(chip, pe0, false), Ok(()));
    assert_eq!(node::occupancy(chip), Ok(0b0000_0001));
    assert_eq!(
        node::open(chip, pe0, false).map_err(|refusal| refusal.code()),
        Err(HELD),
        "a second opener of the same element is refused"
    );
    assert_eq!(
        node::open(chip, fusion, false).map_err(|refusal| refusal.code()),
        Err(HELD),
        "a fusion node that covers a held element is refused whole"
    );
    assert_eq!(
        node::open(chip, pe1, false),
        Ok(()),
        "an element nobody holds is admitted"
    );
    assert_eq!(node::occupancy(chip), Ok(0b0000_0011));
    assert_eq!(node::release(chip, pe0), Ok(0));
    assert_eq!(node::release(chip, pe1), Ok(0));
    assert_eq!(node::occupancy(chip), Ok(0));

    assert_eq!(node::open(chip, wide, false), Ok(()));
    assert_eq!(
        node::occupancy(chip),
        Ok(0b0000_1111),
        "a four-element fusion node marks four elements at once"
    );
    assert_eq!(
        node::open(chip, pe4, false),
        Ok(()),
        "an element outside the fusion span is still free"
    );
    assert_eq!(node::release(chip, wide), Ok(0));
    assert_eq!(node::release(chip, pe4), Ok(0));
    assert_eq!(node::occupancy(chip), Ok(0));
}

#[test]
fn a_release_of_an_idle_node_is_refused() {
    let chip = 4;
    node::withdraw(chip).expect("the function index is inside the span");
    let mgmt = index_of("mgmt");
    assert_eq!(
        node::release(chip, mgmt).map_err(|refusal| refusal.code()),
        Err(OUTSIDE)
    );
}

#[test]
fn withdrawing_a_function_frees_every_element_it_held() {
    let chip = 5;
    node::withdraw(chip).expect("the function index is inside the span");
    let wide = index_of("pe0-3");
    assert_eq!(node::open(chip, wide, false), Ok(()));
    assert_eq!(node::occupancy(chip), Ok(0b0000_1111));
    node::withdraw(chip).expect("the function index is inside the span");
    assert_eq!(
        node::occupancy(chip),
        Ok(0),
        "a function whose device went takes its elements with it"
    );
    assert_eq!(node::openers(chip, wide), Ok(0));
}

#[test]
fn a_function_is_published_once() {
    let chip = 6;
    node::withdraw(chip).expect("the function index is inside the span");
    assert_eq!(node::publish(chip), Ok(()));
    assert_eq!(
        node::publish(chip).map_err(|refusal| refusal.code()),
        Err(HELD),
        "two probes of one function must not publish two sets of nodes"
    );
    node::withdraw(chip).expect("the function index is inside the span");
    assert_eq!(node::publish(chip), Ok(()));
    node::withdraw(chip).expect("the function index is inside the span");
}

#[test]
fn an_ioctl_is_framed_by_its_type_its_number_and_its_argument_size() {
    let channel = index_of("ch0");
    // `_IOWR('N', 2, Dma)` with a twenty-four byte transfer descriptor.
    let to_device = 0xc000_4e00 | (24 << 16) | 2;
    assert_eq!(node::control(channel, to_device), Ok(2));
    let from_device = 0xc000_4e00 | (24 << 16) | 3;
    assert_eq!(node::control(channel, from_device), Ok(3));
    // `_IOWR('N', 4, Firmware)` with a sixteen byte firmware descriptor.
    let firmware = 0xc000_4e00 | (16 << 16) | 4;
    assert_eq!(node::control(channel, firmware), Ok(4));

    let wrong_type = 0xc000_4d00 | (24 << 16) | 2;
    assert_eq!(
        node::control(channel, wrong_type).map_err(|refusal| refusal.code()),
        Err(NO_COMMAND),
        "the vendor refuses a type letter other than 'N'"
    );
    let outside = 0xc000_4e00 | (24 << 16) | 9;
    assert_eq!(
        node::control(channel, outside).map_err(|refusal| refusal.code()),
        Err(NO_COMMAND),
        "the vendor bounds the number between its table start and its length"
    );
    let wrong_size = 0xc000_4e00 | (16 << 16) | 2;
    assert_eq!(
        node::control(channel, wrong_size).map_err(|refusal| refusal.code()),
        Err(OUTSIDE),
        "a descriptor whose size differs from this driver's is refused, not read"
    );
}

#[test]
fn the_management_table_checks_all_three_vendor_descriptors() {
    let mgmt = index_of("mgmt");
    let admin = 0xc000_4e00 | (248 << 16) | 2;
    assert_eq!(node::control(mgmt, admin), Ok(2));
    assert_eq!(node::argument_bytes(mgmt, 2), Ok(248));
    // `_IOWR('N', 3, Window)` with the packed eighteen byte window
    // descriptor `runtime.rs` issues.
    let window = 0xc000_4e00 | (18 << 16) | 3;
    assert_eq!(node::control(mgmt, window), Ok(3));
    assert_eq!(node::argument_bytes(mgmt, 3), Ok(18));
    let get_id = 0x4e04;
    assert_eq!(node::control(mgmt, get_id), Ok(4));
    assert_eq!(node::argument_bytes(mgmt, 4), Ok(0));
    let wrong = 0xc000_4e00 | (18 << 16) | 2;
    assert_eq!(
        node::control(mgmt, wrong).map_err(|refusal| refusal.code()),
        Err(OUTSIDE)
    );
}

#[test]
fn a_bar_node_answers_its_information_request() {
    let bar = index_of("bar2");
    // `_IOWR('N', 0, BarInfo)` with two addresses.
    let information = 0xc000_4e00 | (16 << 16);
    assert_eq!(node::control(bar, information), Ok(0));
    assert_eq!(node::argument_bytes(bar, 0), Ok(16));
}

#[test]
fn a_pe_node_reports_its_capability_ioctl_with_the_vendor_framing() {
    for suffix in ["pe0", "pe0-3"] {
        let index = index_of(suffix);
        assert_eq!(node::control(index, 0x4e00), Ok(0));
        assert_eq!(node::argument_bytes(index, 0), Ok(0));
        assert_eq!(
            node::control(index, 0x4e01).map_err(|refusal| refusal.code()),
            Err(NO_COMMAND),
        );
        assert_eq!(
            node::control(index, 0x8001_4e00).map_err(|refusal| refusal.code()),
            Err(OUTSIDE),
        );
    }
}

#[test]
fn remote_channel_ats_uses_the_installed_r_family() {
    let index = index_of("ch0r");
    assert_eq!(node::control(index, 0xc008_5201), Ok(1));
    assert_eq!(node::argument_bytes(index, 1), Ok(8));
    for number in 0..8u32 {
        let request = 0xc000_4e00 | (24 << 16) | number;
        assert_eq!(
            node::control(index, request).map_err(|refusal| refusal.code()),
            Err(NO_COMMAND),
        );
    }
}

#[test]
fn peer_memory_info_and_distance_use_the_installed_uapi_shapes() {
    let index = index_of("p2pmem");
    assert_eq!(node::control(index, 0xc020_4e00), Ok(0));
    assert_eq!(node::argument_bytes(index, 0), Ok(32));
    assert_eq!(node::control(index, 0xc010_4e01), Ok(1));
    assert_eq!(node::argument_bytes(index, 1), Ok(16));
    assert_eq!(
        node::control(index, 0xc018_4e00).map_err(|e| e.code()),
        Err(OUTSIDE)
    );
    assert_eq!(
        node::control(index, 0xc010_4e02).map_err(|e| e.code()),
        Err(NO_COMMAND)
    );
}

#[test]
fn peer_memory_extent_reserves_soc_and_firmware_windows() {
    let bar4 = 48_u64 << 30;
    let extent = bar4 - (512_u64 << 20);
    assert_eq!(node::p2pmem_extent(bar4), Ok(extent));
    assert_eq!(
        node::admit(index_of("p2pmem"), extent, extent - 4096, 4096),
        Ok(4096)
    );
    assert_eq!(
        node::p2pmem_extent(512_u64 << 20).map_err(|e| e.code()),
        Err(OUTSIDE)
    );
    assert_eq!(
        node::admit(index_of("p2pmem"), extent, extent, 4096)
            .map_err(|e| e.code()),
        Err(OUTSIDE)
    );
}

#[test]
fn peer_memory_distance_bdf_is_an_exact_pci_address() {
    let valid = *b"0000:5e:00.0\0\0\0\0";
    assert_eq!(
        node::parse_bdf(&valid),
        Ok(node::Bdf {
            domain: 0,
            bus: 0x5e,
            device: 0,
            function: 0
        })
    );
    for invalid in [
        *b"0000:5e:20.0\0\0\0\0",
        *b"0000:5e:00.8\0\0\0\0",
        *b"0000:5e:00x0\0\0\0\0",
        *b"0000:5e:00.0x\0\0\0",
    ] {
        assert_eq!(
            node::parse_bdf(&invalid).map_err(|e| e.code()),
            Err(OUTSIDE)
        );
    }
}

#[test]
fn dmar_group_ioctls_match_the_vendor_packed_header() {
    let mapping = index_of("dmar");
    // Installed C UAPI encodes the flexible header's eight bytes. The
    // official 2026.3.0 model SDK encodes a 200-byte capacity in its word.
    assert_eq!(node::control(mapping, 0xc008_4e05), Ok(5));
    assert_eq!(node::control(mapping, 0xc0c8_4e05), Ok(5));
    assert_eq!(node::argument_bytes(mapping, 5), Ok(200));
    assert_eq!(node::control(mapping, 0x4e06), Ok(6));
    assert_eq!(node::argument_bytes(mapping, 6), Ok(0));
    assert_eq!(
        node::control(mapping, 0xc018_4e05).map_err(|refusal| refusal.code()),
        Err(OUTSIDE),
    );
}

#[test]
fn the_kernel_boundary_carries_the_same_numbers() {
    let chip = 7;
    node::withdraw(chip).expect("the function index is inside the span");
    let channel = index_of("ch0");
    assert_eq!(node::rngd_node_count(chip), 33);
    assert_eq!(node::rngd_node_minors(), 1024);
    assert_eq!(node::rngd_node_role(channel), Role::Channel.ordinal());
    assert_eq!(node::rngd_node_bar(index_of("bar4")), 4);
    assert_eq!(node::rngd_node_bar(channel), NO_ADDRESS);
    assert_eq!(node::rngd_node_open(chip, channel, 1), OUTSIDE);
    assert_eq!(node::rngd_node_open(chip, channel, 0), ADMITTED);
    assert_eq!(node::rngd_node_release(chip, channel), 0);
    assert_eq!(
        node::rngd_node_window(index_of("bar0"), 0x1000, 0, 0x1000),
        0x1000
    );
    assert_eq!(
        node::rngd_node_window(index_of("bar0"), 0x1000, 0, 0x2000),
        i64::from(OUTSIDE)
    );
    assert_eq!(
        node::rngd_node_control(channel, 0xc000_4e00 | (24 << 16) | 2),
        2
    );
}
