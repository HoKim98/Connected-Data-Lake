#![cfg(all(feature = "linux", target_os = "linux", target_endian = "little"))]
//! The driverless virt-pci path, checked over everything a host establishes
//! without an accelerator: the PCI identity that selects the function, the
//! sysfs configuration and resource nodes that report its geometry, the BAR
//! window arithmetic the bring-up addresses registers through, the ordered
//! PLDA register plan that stages an image, and the contract names the opener
//! answers with while hardware establishes the remaining registers.
//!
//! The sysfs trees below are fixtures this test writes. They carry the RNGD
//! identity `1ed2:0001` and a BAR table whose extents cover the windows the
//! bring-up maps; every other value in them is arbitrary.

use std::{
    fs::{self, OpenOptions},
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
};

use polytime_machine_npu::{
    Error,
    arch::furiosa::{
        PCI_VENDOR_ID,
        rngd::{
            pcie::{self, Function},
            pcie_mapping,
            queue::{BAR_BYTES, PeRange},
            virt::{self, Stage, Window},
        },
    },
    pci::{Address, Identity},
};

const ENDPOINT: &str = "0000:65:00.0";
const BAR0_BYTES: u64 = 2 << 30;
const BAR2_BYTES: u64 = 4 << 30;
const BAR4_BYTES: u64 = 64 << 30;
const BRIDGE_CONTROL: u32 = 0x23a1;
const AXI_MASTER0: u32 = 4;
const PCIE_INTERFACE: u32 = 0;

/// A 64-byte type-0 configuration header, the span Linux serves to an
/// unprivileged reader.
fn header(vendor: u16, device: u16, header_type: u8) -> [u8; 64] {
    let mut bytes = [0; 64];
    bytes[0..2].copy_from_slice(&vendor.to_le_bytes());
    bytes[2..4].copy_from_slice(&device.to_le_bytes());
    bytes[8] = 0x01;
    bytes[14] = header_type;
    bytes[44..46].copy_from_slice(&vendor.to_le_bytes());
    bytes[46..48].copy_from_slice(&device.to_le_bytes());
    bytes
}

/// One `start end flags` line of the sysfs resource table.
fn resource_line(start: u64, size: u64) -> String {
    if size == 0 {
        return "0x0000000000000000 0x0000000000000000 0x0000000000000000\n"
            .into();
    }
    format!(
        "{start:#018x} {:#018x} {:#018x}\n",
        start + size - 1,
        0x0014_220c
    )
}

/// The fixture BAR table: BAR0, BAR2 and BAR4 present, the rest unused.
fn resource_table() -> String {
    [
        resource_line(0x8000_0000, BAR0_BYTES),
        resource_line(0, 0),
        resource_line(0x60_0000_0000, BAR2_BYTES),
        resource_line(0, 0),
        resource_line(0x40_0000_0000, BAR4_BYTES),
        resource_line(0, 0),
    ]
    .concat()
}

struct Fixture {
    root: tempfile::TempDir,
}

impl Fixture {
    fn new(config: &[u8], resource: &str) -> Self {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("bus/pci/devices").join(ENDPOINT);
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join("config"), config).unwrap();
        fs::write(directory.join("resource"), resource).unwrap();
        Self { root }
    }

    fn rngd() -> Self {
        Self::new(
            &header(PCI_VENDOR_ID, virt::PCI_DEVICE_ID, 0),
            &resource_table(),
        )
    }

    fn sysfs(&self) -> &Path {
        self.root.path()
    }
}

fn endpoint() -> Address {
    ENDPOINT.parse().unwrap()
}

// ---------------------------------------------------------------- identity

#[test]
fn identity_names_the_rngd_endpoint() {
    let fixture = Fixture::rngd();
    let identity = virt::identity(fixture.sysfs(), endpoint()).unwrap();
    assert_eq!(identity.vendor, 0x1ed2);
    assert_eq!(identity.device, 0x0001);
    assert_eq!(identity.vendor, PCI_VENDOR_ID);
    assert_eq!(identity.device, virt::PCI_DEVICE_ID);
    assert!(virt::is_rngd(&identity));
}

#[test]
fn identity_rejects_every_other_function() {
    let others = [
        (PCI_VENDOR_ID, 0x0002),
        (PCI_VENDOR_ID, 0x0000),
        (0x10de, virt::PCI_DEVICE_ID),
        (0x8086, 0x0001),
    ];
    for (vendor, device) in others {
        let fixture =
            Fixture::new(&header(vendor, device, 0), &resource_table());
        let identity = virt::identity(fixture.sysfs(), endpoint()).unwrap();
        assert!(!virt::is_rngd(&identity), "{vendor:#06x}:{device:#06x}");
    }
}

#[test]
fn identity_rejects_a_bridge_header() {
    let fixture = Fixture::new(
        &header(PCI_VENDOR_ID, virt::PCI_DEVICE_ID, 1),
        &resource_table(),
    );
    let error = virt::identity(fixture.sysfs(), endpoint()).unwrap_err();
    assert!(matches!(error, Error::Invalid(_)), "{error}");
    assert!(error.to_string().contains("endpoint header"), "{error}");
}

#[test]
fn identity_rejects_an_absent_function() {
    let root = tempfile::tempdir().unwrap();
    let error = virt::identity(root.path(), endpoint()).unwrap_err();
    assert!(matches!(error, Error::Io { .. }), "{error}");
}

#[test]
fn identity_matching_stays_a_header_decision() {
    let bytes = header(PCI_VENDOR_ID, virt::PCI_DEVICE_ID, 0);
    let identity = Identity::from_config(&bytes).unwrap();
    assert!(virt::is_rngd(&identity));
    assert_eq!(identity.subsystem_vendor, PCI_VENDOR_ID);
    assert_eq!(identity.subsystem_device, virt::PCI_DEVICE_ID);
    assert_eq!(identity.revision, 0x01);
    assert!(Identity::from_config(&bytes[..63]).is_none());
}

// ------------------------------------------------------------- BAR geometry

#[test]
fn bar_sizes_read_the_resource_table() {
    let fixture = Fixture::rngd();
    let sizes = virt::bar_sizes(fixture.sysfs(), endpoint()).unwrap();
    assert_eq!(sizes, [BAR0_BYTES, 0, BAR2_BYTES, 0, BAR4_BYTES, 0]);
    assert_eq!(sizes[usize::from(virt::BAR_CONTROL)], BAR0_BYTES);
    assert_eq!(sizes[usize::from(virt::BAR_QUEUE)], BAR2_BYTES);
    assert_eq!(sizes[usize::from(virt::BAR_MEMORY)], BAR4_BYTES);
}

#[test]
fn bar_sizes_reject_a_short_table() {
    let table = [
        resource_line(0x8000_0000, BAR0_BYTES),
        resource_line(0, 0),
        resource_line(0x60_0000_0000, BAR2_BYTES),
        resource_line(0, 0),
        resource_line(0x40_0000_0000, BAR4_BYTES),
    ]
    .concat();
    let fixture =
        Fixture::new(&header(PCI_VENDOR_ID, virt::PCI_DEVICE_ID, 0), &table);
    let error = virt::bar_sizes(fixture.sysfs(), endpoint()).unwrap_err();
    assert!(error.to_string().contains("fewer than six"), "{error}");
}

#[test]
fn bar_sizes_reject_a_malformed_word() {
    let table = resource_table().replacen("0x0000000080000000", "80000000", 1);
    let fixture =
        Fixture::new(&header(PCI_VENDOR_ID, virt::PCI_DEVICE_ID, 0), &table);
    let error = virt::bar_sizes(fixture.sysfs(), endpoint()).unwrap_err();
    assert!(error.to_string().contains("malformed"), "{error}");
}

#[test]
fn bar_sizes_reject_a_reversed_extent() {
    let table = [
        "0x0000000080000000 0x0000000000000000 0x000000000014220c\n"
            .to_string(),
        resource_line(0, 0),
        resource_line(0, 0),
        resource_line(0, 0),
        resource_line(0, 0),
        resource_line(0, 0),
    ]
    .concat();
    let fixture =
        Fixture::new(&header(PCI_VENDOR_ID, virt::PCI_DEVICE_ID, 0), &table);
    let error = virt::bar_sizes(fixture.sysfs(), endpoint()).unwrap_err();
    assert!(error.to_string().contains("empty"), "{error}");
}

// ------------------------------------------------------------- BAR windows

#[test]
fn the_bridge_window_covers_the_plda_block() {
    assert_eq!(virt::BRIDGE_WINDOW.bar(), virt::BAR_CONTROL);
    assert_eq!(virt::BRIDGE_WINDOW.offset(), pcie::BRIDGE);
    assert_eq!(virt::BRIDGE_WINDOW.offset(), 0x4000_0000);
    assert_eq!(virt::BRIDGE_WINDOW.bytes(), pcie_mapping::MAPPED_BYTES);
    assert_eq!(virt::BRIDGE_WINDOW.bytes(), 0x4000);
    assert_eq!(virt::BRIDGE_WINDOW.last().unwrap(), 0x4000_3fff);
    assert_eq!(virt::BRIDGE_WINDOW.register(0x4000_0000).unwrap(), 0);
    assert_eq!(virt::BRIDGE_WINDOW.register(0x4000_0188).unwrap(), 0x188);
    assert_eq!(virt::BRIDGE_WINDOW.register(0x4000_3ffc).unwrap(), 0x3ffc);
    for outside in [0x3fff_fffc, 0x4000_4000, 0x4000_3ffe, 0x4000_0002] {
        assert!(
            virt::BRIDGE_WINDOW.register(outside).is_err(),
            "{outside:#x}"
        );
    }
}

#[test]
fn the_bridge_window_agrees_with_the_bridge_transport() {
    let mut addresses = vec![
        Function::Physical.bridge_version(),
        Function::Physical.link_status(),
        Function::Physical.host_interrupt_mask(),
        Function::Physical.host_interrupt_status(),
        Function::Physical.local_interrupt_mask(),
        Function::Physical.local_interrupt_status(),
        Function::Physical.msi_address(),
        Function::Physical.msi_status(),
        Function::Physical.power_status(),
    ];
    for channel in 0..pcie::CHANNELS {
        for register in (0x400_u16..=0x428).step_by(4) {
            addresses.push(
                Function::Physical
                    .channel_register(channel, register)
                    .unwrap(),
            );
        }
    }
    for address in addresses {
        assert_eq!(
            virt::BRIDGE_WINDOW.register(address).unwrap(),
            pcie_mapping::window_offset(address).unwrap(),
            "{address:#x}",
        );
    }
}

#[test]
fn the_management_window_carries_the_msix_source_words() {
    assert_eq!(virt::MANAGEMENT_WINDOW.bar(), virt::BAR_CONTROL);
    assert_eq!(virt::MANAGEMENT_WINDOW.offset(), pcie::MSIX);
    assert_eq!(virt::MANAGEMENT_WINDOW.offset(), 0x4002_0000);
    assert_eq!(
        virt::MANAGEMENT_WINDOW
            .register(pcie::MANAGEMENT_SOURCE_STATUS)
            .unwrap(),
        0x2000,
    );
    assert_eq!(
        virt::MANAGEMENT_WINDOW
            .register(pcie::MANAGEMENT_SOURCE_CLEAR)
            .unwrap(),
        0x2010,
    );
    // The two BAR0 blocks stay separate namespaces.
    assert!(
        virt::BRIDGE_WINDOW
            .register(pcie::MANAGEMENT_SOURCE_STATUS)
            .is_err()
    );
    assert!(virt::MANAGEMENT_WINDOW.register(pcie::BRIDGE).is_err());
}

#[test]
fn the_control_windows_fit_the_fixture_bar0() {
    for window in [virt::BRIDGE_WINDOW, virt::MANAGEMENT_WINDOW] {
        assert!(window.fits(BAR0_BYTES).unwrap());
        assert!(!window.fits(1 << 30).unwrap());
        assert!(!window.fits(0).unwrap());
    }
}

#[test]
fn queue_windows_stride_by_processing_element() {
    for lead in 0..8 {
        let window =
            virt::queue_window(PeRange::new(lead, 1).unwrap()).unwrap();
        assert_eq!(window.bar(), virt::BAR_QUEUE);
        assert_eq!(
            window.offset(),
            u64::from(lead) * (512_u64 << 20) + 0x40_0000
        );
        assert_eq!(window.bytes(), BAR_BYTES);
        assert!(window.fits(BAR2_BYTES).unwrap(), "lead {lead}");
    }
    let pe0 = virt::queue_window(PeRange::new(0, 1).unwrap()).unwrap();
    assert_eq!(pe0.offset(), 0x40_0000);
    assert_eq!(pe0.last().unwrap(), 0x80_0fff);
    let pe4 = virt::queue_window(PeRange::new(4, 4).unwrap()).unwrap();
    assert_eq!(pe4.offset(), 0x8040_0000);
}

#[test]
fn window_construction_rejects_impossible_extents() {
    assert_eq!(virt::BARS, 6);
    let beyond = u8::try_from(virt::BARS).unwrap();
    assert!(Window::new(beyond, 0, 0x1000).is_err());
    assert!(Window::new(u8::MAX, 0, 0x1000).is_err());
    assert!(Window::new(virt::BAR_QUEUE, 0, 0).is_err());
    assert!(Window::new(virt::BAR_QUEUE, u64::MAX, 0x1000).is_err());
    assert!(Window::new(virt::BAR_QUEUE, 0x40_0000, BAR_BYTES).is_ok());
}

// --------------------------------------------------------- address windows

#[test]
fn pdma_addresses_add_the_window_displacement() {
    assert_eq!(virt::PE_WINDOW_BASE, 0xc020000000);
    assert_eq!(virt::PE_WINDOW_SIZE, (48 << 30) - (512 << 20));
    assert_eq!(virt::PE_WINDOW_DISPLACEMENT, 0x1000_0000);
    assert_eq!(
        virt::pdma_address(0xc010100000).unwrap(),
        virt::FIRMWARE_STAGING
    );
    assert_eq!(virt::pdma_address(0xc010100000).unwrap(), 0xc020100000);
    assert_eq!(virt::pdma_address(0xc010200000).unwrap(), 0xc020200000);
    assert_eq!(virt::pdma_address(0xc010300000).unwrap(), 0xc020300000);
    assert_eq!(virt::pdma_address(0xc010400000).unwrap(), 0xc020400000);
}

#[test]
fn pdma_addresses_reject_everything_outside_the_window() {
    let first = virt::PE_WINDOW_BASE - virt::PE_WINDOW_DISPLACEMENT;
    let last = first + virt::PE_WINDOW_SIZE - 1;
    assert!(virt::pdma_address(first).is_ok());
    assert!(virt::pdma_address(last).is_ok());
    assert!(virt::pdma_address(first - 1).is_err());
    assert!(virt::pdma_address(last + 1).is_err());
    assert!(virt::pdma_address(0).is_err());
    assert!(virt::pdma_address(u64::MAX).is_err());
}

// ------------------------------------------------------------ register plan

/// BAR0 offset of one channel register, recomputed here from the PLDA layout.
fn channel_register(channel: u8, register: u64) -> u64 {
    pcie::BRIDGE + register + u64::from(channel) * pcie::CHANNEL_STRIDE
}

#[test]
fn host_to_device_publishes_start_last() {
    let host = 0x0000_0001_0000_0000;
    let device = 0x0000_00c0_2010_0000;
    let bytes = 0x2_0000;
    for channel in 0..pcie::CHANNELS {
        let writes = virt::host_to_device(channel, host, device, bytes)
            .unwrap()
            .writes()
            .unwrap();
        let expected = [
            (0x400, PCIE_INTERFACE),
            (0x404, AXI_MASTER0),
            (0x408, 0x0000_0000),
            (0x40c, 0x0000_0001),
            (0x410, 0x2010_0000),
            (0x414, 0x0000_00c0),
            (0x418, bytes),
            (0x41c, BRIDGE_CONTROL),
        ];
        for (write, (register, value)) in writes.iter().zip(expected) {
            assert_eq!(write.bar0_offset, channel_register(channel, register));
            assert_eq!(write.value, value, "{register:#x}");
        }
        // The plan rises through the channel block and publishes START last.
        for pair in writes.windows(2) {
            assert!(pair[0].bar0_offset < pair[1].bar0_offset);
        }
        let control = writes[7];
        assert_eq!(control.bar0_offset, channel_register(channel, 0x41c));
        assert_eq!(control.value & 1, 1);
        for write in &writes[..7] {
            assert_ne!(write.bar0_offset, control.bar0_offset);
        }
        assert!(virt::BRIDGE_WINDOW.register(control.bar0_offset).is_ok());
    }
}

#[test]
fn device_to_host_swaps_the_interfaces() {
    let host = 0x0000_0002_0000_0000;
    let device = 0x0000_00c0_2040_0000;
    let writes = virt::device_to_host(3, device, host, 0x20)
        .unwrap()
        .writes()
        .unwrap();
    assert_eq!(writes[0].value, AXI_MASTER0);
    assert_eq!(writes[1].value, PCIE_INTERFACE);
    assert_eq!(writes[2].value, 0x2040_0000);
    assert_eq!(writes[3].value, 0x0000_00c0);
    assert_eq!(writes[4].value, 0x0000_0000);
    assert_eq!(writes[5].value, 0x0000_0002);
    assert_eq!(writes[6].value, 0x20);
    assert_eq!(writes[7].value, BRIDGE_CONTROL);
    assert_eq!(writes[7].bar0_offset, channel_register(3, 0x41c));
}

#[test]
fn transfer_plans_reject_an_unreachable_channel() {
    for channel in [pcie::CHANNELS, pcie::CHANNELS + 1, u8::MAX] {
        assert!(virt::host_to_device(channel, 0x1000, 0x2000, 0x40).is_err());
        assert!(virt::device_to_host(channel, 0x2000, 0x1000, 0x40).is_err());
    }
    // A zero-length request answers from the published plan, not from START.
    assert!(
        virt::host_to_device(0, 0x1000, 0x2000, 0)
            .unwrap()
            .writes()
            .is_err()
    );
    // Addresses beyond the 47-bit DMA mask answer the same way.
    let beyond = 1_u64 << pcie::DMA_ADDRESS_BITS;
    assert!(
        virt::host_to_device(0, beyond, 0x2000, 0x40)
            .unwrap()
            .writes()
            .is_err()
    );
    assert!(
        virt::device_to_host(0, beyond, 0x2000, 0x40)
            .unwrap()
            .writes()
            .is_err()
    );
}

// ------------------------------------------------------------------- stages

#[test]
fn the_stage_order_is_the_bring_up_sequence() {
    assert_eq!(
        Stage::ORDER,
        [
            Stage::OpenFunction,
            Stage::MatchIdentity,
            Stage::ReadBridgeVersion,
            Stage::ReadLinkStatus,
            Stage::QuiesceChannels,
            Stage::StageBootloader,
            Stage::ReleasePeReset,
            Stage::ProgramPeWindow,
            Stage::StageFirmware,
            Stage::OpenSubmissionPath,
        ],
    );
    for (index, stage) in Stage::ORDER.iter().enumerate() {
        assert_eq!(
            Stage::ORDER.iter().filter(|other| *other == stage).count(),
            1
        );
        assert!(!stage.contract().is_empty(), "{index}");
    }
}

#[test]
fn every_stage_names_a_distinct_contract() {
    let mut contracts: Vec<&str> =
        Stage::ORDER.iter().map(|s| s.contract()).collect();
    contracts.sort_unstable();
    contracts.dedup();
    assert_eq!(contracts.len(), Stage::ORDER.len());
}

#[test]
fn the_established_stages_precede_the_pending_one() {
    let pending = Stage::ORDER.iter().position(|s| !s.established()).unwrap();
    assert_eq!(Stage::ORDER[pending], virt::PENDING);
    assert_eq!(virt::PENDING, Stage::StageBootloader);
    assert_eq!(pending, 5);
    for stage in &Stage::ORDER[..pending] {
        assert!(stage.established(), "{stage:?}");
    }
    // The firmware staging address rests on an established contract, while
    // the window that receives it waits on hardware.
    assert!(Stage::StageFirmware.established());
    for stage in [
        Stage::StageBootloader,
        Stage::ReleasePeReset,
        Stage::ProgramPeWindow,
        Stage::OpenSubmissionPath,
    ] {
        assert!(!stage.established(), "{stage:?}");
    }
}

#[test]
fn the_pending_refusal_names_the_first_missing_contract() {
    let refusal = virt::pending_refusal();
    assert!(matches!(refusal, Error::Unavailable(_)), "{refusal}");
    assert_eq!(refusal.to_string(), virt::PENDING.contract());
    assert_eq!(refusal.to_string(), Stage::StageBootloader.contract());
    assert!(refusal.to_string().contains("bootloader"), "{refusal}");
    assert!(refusal.to_string().contains("awaits hardware"), "{refusal}");
}

#[test]
fn every_pending_contract_names_a_register_or_a_location() {
    for stage in Stage::ORDER.iter().filter(|s| !s.established()) {
        let contract = stage.contract();
        assert!(contract.contains("awaits hardware"), "{contract}");
        assert!(contract.starts_with("RNGD "), "{contract}");
    }
    assert!(
        Stage::ProgramPeWindow.contract().contains("PE DRAM window"),
        "{}",
        Stage::ProgramPeWindow.contract(),
    );
    assert!(
        Stage::OpenSubmissionPath.contract().contains("BAR2"),
        "{}",
        Stage::OpenSubmissionPath.contract(),
    );
}

// ------------------------------------------------- file-backed device model

/// The driverless backing joins the bridge transport without displacing the
/// file backing a device model uses.
#[test]
fn the_file_backing_still_serves_a_device_model() {
    let path: PathBuf = std::env::temp_dir()
        .join(format!("rngd-virt-pci-{}.bar0", std::process::id()));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .unwrap();
    file.set_len(
        pcie::BRIDGE + u64::try_from(pcie_mapping::MAPPED_BYTES).unwrap(),
    )
    .unwrap();
    let view = file.try_clone().unwrap();
    fs::remove_file(&path).unwrap();
    view.write_all_at(&0x0851_1001_u32.to_le_bytes(), pcie::BRIDGE)
        .unwrap();
    view.write_all_at(&0x0020_0510_u32.to_le_bytes(), pcie::BRIDGE + 0x18)
        .unwrap();
    // SAFETY: the mapping covers a private unlinked file this test owns, so
    // it reaches no device register, channel or interrupt vector.
    let bridge =
        unsafe { pcie_mapping::Bridge::map(file, pcie::CHANNEL_MASK_ALL) }
            .unwrap();
    let version = bridge.identity().unwrap();
    assert!(version.recognized());
    assert_eq!(version.product_id(), pcie::PRODUCT_ID);
    let link = bridge.link().unwrap();
    assert_eq!(link.link_width(), 16);
    assert_eq!(link.link_speed(), 5);
    assert_eq!(bridge.reservation(), pcie::CHANNEL_MASK_ALL);
    for channel in 0..pcie::CHANNELS {
        assert!(bridge.reserved(channel));
        assert!(!bridge.running(channel).unwrap());
    }
    assert!(!bridge.reserved(pcie::CHANNELS));
}

#[test]
fn an_empty_reservation_answers_with_a_value() {
    let file = tempfile::tempfile().unwrap();
    file.set_len(
        pcie::BRIDGE + u64::try_from(pcie_mapping::MAPPED_BYTES).unwrap(),
    )
    .unwrap();
    // SAFETY: the mapping covers a private file this test owns alone.
    let Err(error) = (unsafe { pcie_mapping::Bridge::map(file, 0) }) else {
        panic!("an empty reservation answers with a value");
    };
    assert!(
        error.to_string().contains("empty PLDA channel reservation"),
        "{error}"
    );
}
