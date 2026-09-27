//! The identity contract, checked against the record it was read from.
//!
//! Every assertion below states what this crate publishes and names where the
//! expected value comes from: the RNGD 2026.3.1 source index this tree pins at
//! `contrib/polytime-machine-npu/tests/reference/rngd-control-source.json`, or
//! the live capture of a bound function recorded in
//! `contrib/polytime-machine-npu/docs/furiosa/rngd/VENDOR_TOOLING.md`.
//!
//! No test here supplies a sensor value and then checks it. A test that
//! manufactures the proof it checks proves nothing, so the sensor tests check
//! the transport rule alone: that a word the device supplied reaches userspace
//! unchanged, and that a channel with no register contract answers a refusal
//! instead of a number.

use furiosa_npu_driver_rngd_guest::identity::{
    self, CLASS, DEVICE, DOORBELL, DOORBELL_BYTES, DRIVER_NAME, Header,
    POWER_AVERAGE, POWER_MAXIMUM, SUBSYSTEM_DEVICE, SUBSYSTEM_VENDOR, Source,
    TEMPERATURES, Unit, VENDOR,
};

/// The identity every RNGD function on the accelerator host publishes.
fn observed() -> Header {
    Header {
        vendor: VENDOR,
        device: DEVICE,
        class: CLASS,
        subsystem_vendor: SUBSYSTEM_VENDOR,
        subsystem_device: SUBSYSTEM_DEVICE,
    }
}

#[test]
fn the_header_is_the_one_a_bound_function_publishes() {
    // `/sys/bus/pci/devices/0000:9d:00.0` reads vendor 0x1ed2, device 0x0001,
    // class 0x120000 and the same pair in its subsystem words, and
    // `npu_fn_config.h:22` and `:24` declare the first two.
    let header = identity::header().expect("the identity is served");
    assert_eq!(header.vendor, 0x1ed2);
    assert_eq!(header.device, 0x0001);
    assert_eq!(header.class, 0x0012_0000);
    assert_eq!(header.subsystem_vendor, 0x1ed2);
    assert_eq!(header.subsystem_device, 0x0001);
}

#[test]
fn the_driver_name_is_the_one_a_bound_function_links_to() {
    // `NPU_MOD_NAME` at `npu_pdma.h:52`, and the `driver` symbolic link of a
    // bound function on the accelerator host.
    assert_eq!(
        identity::driver_name().expect("the driver name is served"),
        "furiosa_rngd"
    );
    assert_eq!(DRIVER_NAME, "furiosa_rngd");
}

#[test]
fn every_other_identity_is_refused_as_a_value() {
    assert!(identity::accepts(observed()));
    // `PCI_DEVICE_ID_FURIOSA_RNGD_PLUS` 0x0002 and
    // `PCI_DEVICE_ID_FURIOSA_RNGD_VF` 0x0003 at `npu_fn_config.h:25` and `:26`
    // are FuriosaAI parts this driver does not serve.
    for device in [0x0000, 0x0002, 0x0003, 0xffff] {
        let mut other = observed();
        other.device = device;
        assert!(!identity::accepts(other), "device {device:#06x}");
    }
    for vendor in [0x0000, 0x1af4, 0x8086, 0xffff] {
        let mut other = observed();
        other.vendor = vendor;
        assert!(!identity::accepts(other), "vendor {vendor:#06x}");
    }
    // A storage or network class carrying the same identity words is not a
    // processing accelerator.
    for class in [0x0000_0000, 0x0001_0802, 0x0002_0000, 0x0012_0001] {
        let mut other = observed();
        other.class = class;
        assert!(!identity::accepts(other), "class {class:#010x}");
    }
    let mut other = observed();
    other.subsystem_vendor = 0x1af4;
    assert!(!identity::accepts(other));
    let mut other = observed();
    other.subsystem_device = 0x0002;
    assert!(!identity::accepts(other));
}

#[test]
fn the_kernel_boundary_answers_the_same_match() {
    assert_eq!(
        identity::rngd_identity_accepts(
            0x1ed2,
            0x0001,
            0x0012_0000,
            0x1ed2,
            0x0001
        ),
        1
    );
    assert_eq!(
        identity::rngd_identity_accepts(
            0x1ed2,
            0x0002,
            0x0012_0000,
            0x1ed2,
            0x0001
        ),
        0
    );
    // A word wider than the PCI header carries is not an identity at all.
    assert_eq!(
        identity::rngd_identity_accepts(
            0x0001_1ed2,
            0x0001,
            0x0012_0000,
            0x1ed2,
            0x0001
        ),
        0
    );
    assert_eq!(identity::rngd_identity_vendor(), 0x1ed2);
    assert_eq!(identity::rngd_identity_device(), 0x0001);
    assert_eq!(identity::rngd_identity_class(), 0x0012_0000);
    assert_eq!(identity::rngd_identity_subsystem_vendor(), 0x1ed2);
    assert_eq!(identity::rngd_identity_subsystem_device(), 0x0001);
}

#[test]
fn the_twelve_temperature_labels_stand_in_the_captured_order() {
    // The order is the sensor enum at `npu_mgmt_hwmon.c:44`, and the label
    // strings are the ones `hwmon/hwmonN/tempN_label` published on the
    // accelerator host.
    let expected = [
        "PEAK", "NPU_PE0", "NPU_PE1", "NPU_PE2", "NPU_PE3", "NPU_PE4",
        "NPU_PE5", "NPU_PE6", "NPU_PE7", "MEMORY0", "MEMORY1", "AMBIENT",
    ];
    assert_eq!(expected.len(), TEMPERATURES);
    for (index, label) in expected.iter().enumerate() {
        let channel = identity::channel(index).expect("a temperature channel");
        assert_eq!(channel.label, *label, "channel {index}");
        assert_eq!(channel.unit, Unit::Millidegree, "channel {index}");
        assert_eq!(
            channel.input,
            format!("temp{}_input", index + 1),
            "channel {index}"
        );
        assert_eq!(
            identity::label_name(index).expect("a label attribute"),
            format!("temp{}_label", index + 1),
            "channel {index}"
        );
    }
}

#[test]
fn every_temperature_reads_the_doorbell_word_its_case_reads() {
    // `npu_sensor_show` reads one word per case at `npu_mgmt_hwmon.c:151`
    // through `:184`, and each name resolves in `doorbell_address_map.h` from
    // `VF_CONF0` at zero with `DB_ENTRY_SIZE` of four. The eight PE channels
    // split across two clusters: PE0..PE3 are TEMP_CL0PE0..3 and PE4..PE7 are
    // TEMP_CL1PE0..3, which is why the run is not contiguous.
    let expected = [
        ("PEAK", 0x274_usize),
        ("NPU_PE0", 0x278),
        ("NPU_PE1", 0x27c),
        ("NPU_PE2", 0x280),
        ("NPU_PE3", 0x284),
        ("NPU_PE4", 0x298),
        ("NPU_PE5", 0x29c),
        ("NPU_PE6", 0x2a0),
        ("NPU_PE7", 0x2a4),
        ("MEMORY0", 0x2b8),
        ("MEMORY1", 0x2bc),
        ("AMBIENT", 0x2c0),
    ];
    for (index, (label, offset)) in expected.iter().enumerate() {
        let channel = identity::channel(index).expect("a temperature channel");
        assert_eq!(channel.label, *label);
        assert_eq!(
            channel.source,
            Source::Doorbell(*offset),
            "channel {index}"
        );
        assert_eq!(
            identity::channel_source(index).expect("a served source"),
            *offset
        );
        assert!(
            *offset < DOORBELL_BYTES,
            "channel {index} inside the window"
        );
    }
}

#[test]
fn the_power_channel_publishes_an_average_a_maximum_and_one_label() {
    // `power1_average` is `PWR_RMS_TOTAL_ADDR` at 0x2c4, read at
    // `npu_mgmt_hwmon.c:187`; `power1_max` is `PWR_MAX_TOTAL_ADDR` at 0x31c,
    // read at `:191`. The host published `power1_label RMS_TOTAL`.
    let average = identity::channel(POWER_AVERAGE).expect("the power average");
    assert_eq!(average.label, "RMS_TOTAL");
    assert_eq!(average.input, "power1_average");
    assert_eq!(average.source, Source::Doorbell(0x2c4));
    assert_eq!(average.unit, Unit::Microwatt);
    assert_eq!(
        identity::label_name(POWER_AVERAGE).expect("a label attribute"),
        "power1_label"
    );

    let maximum = identity::channel(POWER_MAXIMUM).expect("the power maximum");
    assert_eq!(maximum.input, "power1_max");
    assert_eq!(maximum.source, Source::Doorbell(0x31c));
    assert_eq!(maximum.unit, Unit::Microwatt);
    // hwmon names a power channel once, so the maximum publishes no label of
    // its own and says so rather than repeating one.
    assert!(identity::label_name(POWER_MAXIMUM).is_err());

    assert_eq!(identity::channels().expect("a channel count"), 14);
    assert_eq!(identity::rngd_hwmon_channels(), 14);
    assert_eq!(identity::rngd_hwmon_temperatures(), 12);
}

#[test]
fn a_channel_beyond_the_table_is_refused_rather_than_answered() {
    for index in [14_usize, 15, 100, usize::MAX] {
        assert!(identity::channel(index).is_err(), "channel {index}");
        assert!(identity::channel_source(index).is_err(), "channel {index}");
        assert!(identity::reading(index, 30_644).is_err(), "channel {index}");
        assert_eq!(identity::rngd_hwmon_available(index), 0, "channel {index}");
        assert!(identity::rngd_hwmon_offset(index) < 0, "channel {index}");
    }
}

#[test]
fn a_channel_with_no_register_contract_answers_unavailable() {
    // The driver publishes a number only where this tree names the register
    // the number comes from. A source with no register answers a refusal, and
    // a fabricated temperature never reaches the attribute.
    assert!(Source::Unavailable.offset().is_err());
    assert_eq!(
        Source::Doorbell(0x274).offset().expect("a served source"),
        0x274
    );
    for index in 0..14 {
        assert_eq!(identity::rngd_hwmon_available(index), 1, "channel {index}");
    }
}

#[test]
fn a_reading_matches_the_vendor_hwmon_units() {
    // `npu_mgmt_hwmon.c:186-193` multiplies power readings by 1000 to
    // publish microwatts. Temperature readings already carry millidegrees.
    for index in 0..12 {
        assert_eq!(identity::reading(index, 0).expect("a reading"), 0);
        assert_eq!(identity::reading(index, 1).expect("a reading"), 1);
        assert_eq!(
            identity::reading(index, 2_147_483_647).expect("a reading"),
            2_147_483_647
        );
        // A word with the top bit set is a negative reading, not a value
        // above two billion.
        assert_eq!(
            identity::reading(index, 0xffff_ffff).expect("a reading"),
            -1
        );
        assert_eq!(
            identity::reading(index, 0x8000_0000).expect("a reading"),
            -2_147_483_648
        );
    }
    for index in [POWER_AVERAGE, POWER_MAXIMUM] {
        assert_eq!(identity::reading(index, 0).expect("zero power"), 0);
        assert_eq!(identity::reading(index, 39_000).expect("39 W"), 39_000_000);
        assert_eq!(identity::reading(index, 0xffff_ffff).expect("signed power"), -1000);
    }
}

#[test]
fn the_kernel_boundary_places_a_reading_or_refuses() {
    let mut value: i64 = 0;
    // SAFETY: `value` is a writable `i64` this thread alone holds.
    let answer =
        unsafe { identity::rngd_hwmon_reading(0, 25_000, &raw mut value) };
    assert_eq!(answer, 0);
    assert_eq!(value, 25_000);

    let answer = unsafe {
        identity::rngd_hwmon_reading(POWER_AVERAGE, 39_000, &raw mut value)
    };
    assert_eq!(answer, 0);
    assert_eq!(value, 39_000_000);

    let mut untouched: i64 = -7;
    // SAFETY: as above.
    let answer =
        unsafe { identity::rngd_hwmon_reading(14, 25_000, &raw mut untouched) };
    assert!(answer < 0);
    assert_eq!(untouched, -7, "a refused channel writes nothing");

    // A null destination is refused rather than written.
    // SAFETY: the call is given a null pointer on purpose, which the export
    // answers before any write.
    let answer = unsafe {
        identity::rngd_hwmon_reading(0, 25_000, core::ptr::null_mut())
    };
    assert!(answer < 0);
}

#[test]
fn the_chip_name_is_rngd_followed_by_the_instance_number() {
    // `npu_mgmt_ctrl_init` writes `"rngd%u"` with `mctrl->npu_id` at
    // `npu_mgmt.c:901`, and `npu_pdma_id_alloc` at `npu_pdma.c:1087` assigns
    // that instance in bus order, so the first function names its chip rngd0.
    for chip in 0..8_u32 {
        assert_eq!(
            identity::hwmon_name(chip).expect("a chip name"),
            format!("rngd{chip}")
        );
    }
    assert!(identity::hwmon_name(8).is_err());
    assert!(identity::hwmon_name(u32::MAX).is_err());
}

#[test]
fn a_chip_name_reaches_the_kernel_half_or_reports_no_room() {
    let mut buffer = [0_u8; 16];
    // SAFETY: `buffer` addresses sixteen writable bytes this thread alone
    // holds.
    let written = unsafe {
        identity::rngd_hwmon_name(0, buffer.as_mut_ptr(), buffer.len())
    };
    assert_eq!(written, 5);
    assert_eq!(&buffer[..5], b"rngd0");

    let mut narrow = [0_u8; 2];
    // SAFETY: as above, with two bytes.
    let answer = unsafe {
        identity::rngd_hwmon_name(0, narrow.as_mut_ptr(), narrow.len())
    };
    assert_eq!(answer, furiosa_npu_driver_rngd_guest::NO_ROOM);
    assert_eq!(narrow, [0, 0], "a refused name writes nothing");
}

#[test]
fn the_bridge_is_recognized_only_by_its_product_identity() {
    // `PLDA_BRIDGE_PRODUCT_ID` is 0x511 at `plda_address_map.h:94`, and the
    // version word carries it in bits 12 through 23, the field
    // `BridgeVersion::product_id` reads in `pcie.rs:698`.
    let word = (4_u32 << 24) | (0x511 << 12) | 0x123;
    assert!(identity::bridge_recognized(word));
    assert_eq!(identity::bridge_product(word), 0x511);
    assert_eq!(identity::bridge_channels(word), 4);
    assert_eq!(identity::rngd_identity_bridge_recognized(word), 1);

    for product in [0_u32, 0x510, 0x512, 0xfff] {
        let other = (8_u32 << 24) | (product << 12);
        assert!(
            !identity::bridge_recognized(other),
            "product {product:#05x}"
        );
        assert_eq!(identity::rngd_identity_bridge_recognized(other), 0);
    }
}

#[test]
fn the_link_status_word_splits_where_the_bridge_declares_it() {
    // `LinkStatus::link_width` reads bits 0 through 7 and `link_speed` bits 8
    // through 13, in `pcie.rs:713` and `:715`.
    let word = (4_u32 << 8) | 16;
    assert_eq!(identity::link_width(word), 16);
    assert_eq!(identity::link_speed(word), 4);
}

#[test]
fn a_boot_failure_is_named_rather_than_ignored() {
    // `npu_check_boot_failure` refuses PLL/HBM masks at :620/:626 and logs
    // power sense bit 2 at :632 before returning zero at :636.
    assert_eq!(identity::boot_failure(0).expect("a healthy word"), 0);
    assert_eq!(
        identity::boot_failure(1 << 8).expect("a word with no boot bit"),
        1 << 8
    );
    assert_eq!(identity::rngd_identity_boot_failure(0), 0);
    assert_eq!(identity::boot_failure(1 << 2), Ok(1 << 2));
    assert_eq!(identity::rngd_identity_boot_failure(1 << 2), 0);
    for mask in [1_u32 << 0, 1 << 1] {
        assert!(identity::boot_failure(mask).is_err(), "mask {mask:#x}");
        assert!(
            identity::rngd_identity_boot_failure(mask) < 0,
            "mask {mask:#x}"
        );
    }

    let mut buffer = [0_u8; 64];
    // SAFETY: `buffer` addresses sixty-four writable bytes this thread alone
    // holds.
    let written = unsafe {
        identity::rngd_identity_boot_failure_name(
            1,
            buffer.as_mut_ptr(),
            buffer.len(),
        )
    };
    assert!(written > 0);
    let text = core::str::from_utf8(
        &buffer[..usize::try_from(written).expect("a byte count")],
    )
    .expect("a name");
    assert_eq!(text, "device boot failure: PLL lock fail");
}

#[test]
fn the_control_window_reaches_the_bridge_and_the_doorbell() {
    // `PCIE_BRIDGE_OFFSET` 0x40000000 at `npu_fn_config.h:27`,
    // `MSIX_INTF_OFFSET` 0x40020000 at `:37`, `DB_IPC_MEM_OFFSET` 0x100000 at
    // `:38`, and `DOORBELL_MEM_SIZE` of SZ_1K at
    // `doorbell_address_map.h:27`.
    assert_eq!(identity::BRIDGE, 0x4000_0000);
    assert_eq!(identity::MSIX, 0x4002_0000);
    assert_eq!(DOORBELL, 0x0010_0000);
    assert_eq!(DOORBELL_BYTES, 0x400);
    assert_eq!(identity::BRIDGE_VERSION, 0x4000_0000);
    assert_eq!(identity::LINK_STATUS, 0x4000_0018);
    assert_eq!(identity::HOST_INTERRUPT_MASK, 0x4000_0188);
    assert_eq!(identity::HOST_INTERRUPT_STATUS, 0x4000_018c);
    assert_eq!(identity::HARDWARE_ERROR, 0x3fc);
    assert_eq!(identity::INITIAL_HOST_MASK, 0);
    assert_eq!(identity::DMA_ADDRESS_BITS, 47);
    // A mapping that reaches the bridge block reaches the doorbell window,
    // which sits far below it.
    let window = u64::try_from(DOORBELL_BYTES).expect("a window size");
    assert!(identity::CONTROL_BYTES > DOORBELL + window);
    assert_eq!(identity::rngd_identity_doorbell_offset(), 0x0010_0000);
    assert_eq!(identity::rngd_identity_hardware_error_offset(), 0x3fc);
    assert_eq!(identity::rngd_identity_initial_host_mask(), 0);
    assert_eq!(identity::rngd_identity_control_bar(), 0);
}

#[test]
fn the_bring_up_order_is_published_and_bounded() {
    let count = identity::steps().expect("a step count");
    assert_eq!(count, 9);
    assert_eq!(identity::rngd_identity_steps(), 9);
    let mut registers = Vec::new();
    for index in 0..count {
        let step = identity::step(index).expect("a bring-up step");
        assert!(!step.name.is_empty(), "step {index}");
        if let Some(register) = step.register {
            registers.push(register);
        }
    }
    // The bridge is read before any interrupt source is touched, and the mask
    // write is last, so no source can raise an interrupt before the transfer
    // stream installs a handler.
    assert_eq!(
        registers,
        vec![0x4000_0000, 0x4000_0018, 0x0010_03fc, 0x4000_0188,]
    );
    assert!(identity::step(count).is_err());
}

#[test]
fn a_function_beyond_the_table_is_refused_as_a_value() {
    for function in 0..8_u32 {
        assert!(identity::probe(function).is_ok());
        assert!(identity::remove(function).is_ok());
        assert_eq!(identity::rngd_identity_probe(function), 0);
        assert_eq!(identity::rngd_identity_remove(function), 0);
    }
    for function in [8_u32, 9, u32::MAX] {
        assert!(identity::probe(function).is_err());
        assert!(identity::remove(function).is_err());
        assert_eq!(
            identity::rngd_identity_probe(function),
            furiosa_npu_driver_rngd_guest::REFUSED
        );
    }
}
