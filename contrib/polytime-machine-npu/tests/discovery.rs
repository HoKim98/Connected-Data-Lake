#![cfg(feature = "std")]

use polytime_machine_npu::FuriosaArchitecture as Architecture;
use polytime_machine_npu::device::{Device, discover};
use std::{fs, path::Path};

fn fixture(root: &Path, arch: Architecture, index: u8, address: &str) {
    let mgmt = root
        .join("class")
        .join(arch.management_class())
        .join(arch.management_name(index));
    fs::create_dir_all(&mgmt).unwrap();
    fs::write(mgmt.join("platform_type"), "FuriosaAI\n").unwrap();
    let health = match arch {
        Architecture::Warboy => "1\n",
        Architecture::Rngd => "0\n",
    };
    fs::write(mgmt.join(arch.health_attribute()), health).unwrap();
    fs::write(mgmt.join("busname"), format!("{address}\n")).unwrap();
    let pci = root.join("bus/pci/devices").join(address);
    fs::create_dir_all(&pci).unwrap();
    let mut config = [0; 64];
    config[..2].copy_from_slice(&[0xd2, 0x1e]);
    config[11] = 0x12;
    fs::write(pci.join("config"), config).unwrap();
}

#[test]
fn missing_driver_is_empty_inventory_not_a_simulated_npu() {
    let dir = tempfile::tempdir().unwrap();
    assert!(discover(dir.path()).unwrap().is_empty());
    assert!(Device::probe(dir.path(), Architecture::Warboy, 0).is_err());
}

#[test]
fn both_driver_layouts_and_virtual_function_parent_are_discovered() {
    let dir = tempfile::tempdir().unwrap();
    fixture(dir.path(), Architecture::Warboy, 4, "0000:6d:00.0");
    fixture(dir.path(), Architecture::Warboy, 1, "0000:6e:00.0");
    fixture(dir.path(), Architecture::Rngd, 0, "0000:00:03.1");
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        "../0000:00:03.0",
        dir.path().join("bus/pci/devices/0000:00:03.1/physfn"),
    )
    .unwrap();
    let devices = discover(dir.path()).unwrap();
    assert_eq!(
        devices.iter().map(|d| d.index).collect::<Vec<_>>(),
        [1, 4, 0]
    );
    assert_eq!(devices[2].architecture, Architecture::Rngd);
    #[cfg(unix)]
    assert_eq!(
        devices[2].physical_function.unwrap().to_string(),
        "0000:00:03.0"
    );
    assert_eq!(devices[0].physical_function, None);
}

#[test]
fn rngd_device_state_is_an_error_flag() {
    let dir = tempfile::tempdir().unwrap();
    fixture(dir.path(), Architecture::Rngd, 0, "0000:81:00.0");
    assert_eq!(discover(dir.path()).unwrap().len(), 1);
    for invalid in ["1", "2", "true", "", "-1"] {
        fs::write(
            dir.path()
                .join("class/rngd_mgmt/rngd!npu0mgmt/device_state"),
            invalid,
        )
        .unwrap();
        assert!(discover(dir.path()).is_err(), "device_state={invalid:?}");
    }
}

#[test]
fn corrupt_platform_health_bus_and_pci_never_pass_discovery() {
    for (attribute, value) in [
        ("platform_type", "Other"),
        ("alive", "0"),
        ("alive", "true"),
        ("busname", "../../../etc/passwd"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        fixture(dir.path(), Architecture::Warboy, 0, "0000:6d:00.0");
        fs::write(
            dir.path().join("class/npu_mgmt/npu0_mgmt").join(attribute),
            value,
        )
        .unwrap();
        assert!(discover(dir.path()).is_err(), "{attribute}={value}");
    }
    for config in [vec![0; 64], vec![0xd2, 0x1e]] {
        let dir = tempfile::tempdir().unwrap();
        fixture(dir.path(), Architecture::Warboy, 0, "0000:6d:00.0");
        fs::write(
            dir.path().join("bus/pci/devices/0000:6d:00.0/config"),
            config,
        )
        .unwrap();
        assert!(discover(dir.path()).is_err());
    }
}
