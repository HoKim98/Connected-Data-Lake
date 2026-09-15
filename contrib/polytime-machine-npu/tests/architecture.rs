use polytime_machine_npu::{FuriosaArchitecture, arch::furiosa::PCI_VENDOR_ID};
use polytime_machine_npu::{
    WarboyConfig,
    pci::{Address, Identity},
};

#[test]
fn pci_address_is_strict_and_canonical() {
    let address: Address = "abcd:02:1f.7".parse().unwrap();
    assert_eq!(address.domain, 0xabcd);
    assert_eq!(address.device(), 31);
    assert_eq!(address.function(), 7);
    assert_eq!(address.to_string(), "abcd:02:1f.7");
    for bad in [
        "0000:00:20.0",
        "0000:00:00.8",
        "0000:00:00.0/../../x",
        "00:00.0",
        "é000:00:00.0",
        "0000:00:00.0\n",
    ] {
        assert!(bad.parse::<Address>().is_err(), "{bad}");
    }
}

#[test]
fn pci_header_is_little_endian_and_rejects_bridges_or_absence() {
    let mut config = [0; 64];
    config[..4].copy_from_slice(&[0xd2, 0x1e, 0xab, 0xcd]);
    config[8..12].copy_from_slice(&[2, 0, 0, 0x12]);
    config[44..48].copy_from_slice(&[0xd2, 0x1e, 0x34, 0x12]);
    config[14] = 0x80; // multifunction endpoint
    let identity = Identity::from_config(&config).unwrap();
    assert_eq!(identity.vendor, PCI_VENDOR_ID);
    assert_eq!(identity.device, 0xcdab);
    assert_eq!(identity.class, 0x120000);
    assert_eq!(identity.subsystem_device, 0x1234);
    assert!(Identity::from_config(&config[..63]).is_none());
    config[14] = 1;
    assert!(Identity::from_config(&config).is_none());
    assert!(Identity::from_config(&[255; 64]).is_none());
    assert!(Identity::from_config(&[0; 64]).is_none());
}

#[test]
fn warboy_geometry_and_rngd_architecture_remain_distinct() {
    assert_eq!(WarboyConfig::Pe0.pe_mask(), 1);
    assert_eq!(WarboyConfig::Pe1.pe_mask(), 2);
    assert_eq!(WarboyConfig::Fused.pe_mask(), 3);
    assert_eq!(FuriosaArchitecture::Warboy.pcie_link(), (4, 8));
    assert_eq!(FuriosaArchitecture::Rngd.pcie_link(), (5, 16));
    assert_eq!(FuriosaArchitecture::Warboy.health_attribute(), "alive");
    assert_eq!(FuriosaArchitecture::Rngd.health_attribute(), "device_state");
}
