//! The manage stream's contracts, checked against the formats their readers
//! parse.
//!
//! Every test here reads one value once and checks it. None of them pairs two
//! samples of one live reading, and none of them writes the answer it then
//! checks: the answers come from the driver's own table, and the expectations
//! are the vendor formats the reverse-engineering record states.
//!
//! The holder table is one static, shared by every test in this file, so each
//! test claims its own function index. The table carries eight, and the index
//! each test uses is named beside it.

use furiosa_npu_driver_rngd_guest::manage::{
    self, ELEMENTS, Fill, Health, OCCUPANCY_BYTES, Refusal,
};

/// The format `runtime.rs` parses: eight whitespace fields, each `0` when the
/// function is idle.
///
/// `contrib/polytime-machine-npu/src/arch/furiosa/rngd/runtime.rs` refuses a
/// session unless `occupied.split_whitespace().count() == 8` and no field
/// differs from `"0"`.
#[test]
fn an_idle_function_renders_eight_zero_fields() {
    // Function 0 is claimed by no other test in this file.
    let mut buffer = [0u8; 64];
    let filled = manage::occupancy(0, &mut buffer);
    assert_eq!(filled, Fill::Wrote(OCCUPANCY_BYTES));
    let Fill::Wrote(written) = filled else {
        unreachable!("the rendering answered a count above")
    };
    let text = core::str::from_utf8(&buffer[..written])
        .expect("the rendering is text");
    assert_eq!(text, "0\n0\n0\n0\n0\n0\n0\n0\n");
    assert_eq!(text.split_whitespace().count(), 8);
    assert!(text.split_whitespace().all(|field| field == "0"));
}

/// A claim marks exactly the element it claimed, and leaves the field count
/// that the reader requires.
#[test]
fn a_claim_marks_one_field_and_a_release_clears_it() {
    // Function 1 is claimed by no other test in this file.
    let chip = 1;
    assert_eq!(manage::claim(chip, 3, 4242), Ok(()));

    let mut buffer = [0u8; 64];
    let Fill::Wrote(written) = manage::occupancy(chip, &mut buffer) else {
        panic!("a claimed function still renders its occupancy")
    };
    let text = core::str::from_utf8(&buffer[..written])
        .expect("the rendering is text");
    assert_eq!(text, "0\n0\n0\n1\n0\n0\n0\n0\n");
    assert_eq!(text.split_whitespace().count(), 8);

    assert_eq!(manage::release(chip, 3, 4242), Ok(()));
    let Fill::Wrote(written) = manage::occupancy(chip, &mut buffer) else {
        panic!("a released function still renders its occupancy")
    };
    let text = core::str::from_utf8(&buffer[..written])
        .expect("the rendering is text");
    assert!(text.split_whitespace().all(|field| field == "0"));
}

/// A second claim of a held element is refused and names the holder, which is
/// the refusal `npu_pe_ncdev_open` answers with `PE(%u) already in use`.
#[test]
fn a_held_element_refuses_a_second_claim() {
    // Function 2 is claimed by no other test in this file.
    let chip = 2;
    assert_eq!(manage::claim(chip, 0, 11), Ok(()));
    assert_eq!(manage::claim(chip, 0, 12), Err(Refusal::Held(11)));
    assert_eq!(manage::claim(chip, 1, 12), Ok(()));
    assert_eq!(manage::release(chip, 0, 11), Ok(()));
    assert_eq!(manage::release(chip, 1, 12), Ok(()));
}

/// A process that does not hold an element cannot release it.
#[test]
fn a_release_by_another_process_is_refused() {
    // Function 3 is claimed by no other test in this file.
    let chip = 3;
    assert_eq!(manage::claim(chip, 5, 71), Ok(()));
    assert_eq!(manage::release(chip, 5, 72), Err(Refusal::NotHeld));
    assert_eq!(manage::occupied(chip, 5), Ok(true));
    assert_eq!(manage::release(chip, 5, 71), Ok(()));
    assert_eq!(manage::occupied(chip, 5), Ok(false));
}

/// One release frees every element one process holds, which is what the
/// release handler of a character device answers when its holder exits.
#[test]
fn one_release_frees_every_element_a_process_holds() {
    // Function 4 is claimed by no other test in this file.
    let chip = 4;
    for element in [0, 2, 7] {
        assert_eq!(manage::claim(chip, element, 909), Ok(()));
    }
    assert_eq!(manage::claim(chip, 4, 910), Ok(()));

    assert_eq!(manage::release_process(chip, 909), Ok(3));
    let mut buffer = [0u8; 64];
    let Fill::Wrote(written) = manage::occupancy(chip, &mut buffer) else {
        panic!("the function still renders its occupancy")
    };
    let text = core::str::from_utf8(&buffer[..written])
        .expect("the rendering is text");
    assert_eq!(text, "0\n0\n0\n0\n1\n0\n0\n0\n");

    assert_eq!(manage::release_process(chip, 910), Ok(1));
    assert_eq!(manage::release_process(chip, 909), Ok(0));
}

/// The holder table pairs a process with the element it holds and carries the
/// command name the kernel records, which is the pairing `furiosa-smi ps`
/// prints as `PID | NPU core | CMD`.
#[test]
fn the_holder_table_pairs_a_process_with_an_element() {
    // Function 5 is claimed by no other test in this file.
    let chip = 5;
    let mut buffer = [0u8; 128];
    assert_eq!(manage::holders(chip, &mut buffer), Fill::Wrote(0));

    assert_eq!(manage::claim_named(chip, 6, 31337, b"furiosa-llm"), Ok(()));
    let held = manage::holder(chip, 6).expect("the element carries a holder");
    assert_eq!(held.element, 6);
    assert_eq!(held.process, 31337);
    assert_eq!(held.command(), b"furiosa-llm");

    let Fill::Wrote(written) = manage::holders(chip, &mut buffer) else {
        panic!("the holder table renders")
    };
    let text = core::str::from_utf8(&buffer[..written])
        .expect("the rendering is text");
    assert_eq!(text, "6 31337 furiosa-llm\n");

    assert_eq!(manage::release(chip, 6, 31337), Ok(()));
    assert_eq!(manage::holder(chip, 6), Err(Refusal::NotHeld));
    assert_eq!(manage::holders(chip, &mut buffer), Fill::Wrote(0));
}

/// An idle function renders an empty holder table, which is the empty table
/// `furiosa-smi ps` prints when no core is held.
#[test]
fn an_idle_function_renders_an_empty_holder_table() {
    // Function 6 is claimed by no other test in this file.
    let mut buffer = [0u8; 128];
    assert_eq!(manage::holders(6, &mut buffer), Fill::Wrote(0));
}

/// A command name longer than the kernel's own width is carried to that width
/// and no further, and every byte outside printable text is replaced, so one
/// holder is always one line.
#[test]
fn a_command_name_is_carried_to_the_width_the_kernel_records() {
    // Function 7 is claimed by no other test in this file.
    let chip = 7;
    let claimed = manage::claim_named(chip, 0, 5, b"0123456789abcdefghij");
    assert_eq!(claimed, Ok(()));
    let held = manage::holder(chip, 0).expect("the element carries a holder");
    assert_eq!(held.command(), b"0123456789abcdef");

    let mut buffer = [0u8; 128];
    let Fill::Wrote(written) = manage::holders(chip, &mut buffer) else {
        panic!("the holder table renders")
    };
    let text = core::str::from_utf8(&buffer[..written])
        .expect("the rendering is text");
    assert_eq!(text, "0 5 0123456789abcdef\n");
    assert_eq!(text.lines().count(), 1);
    assert_eq!(manage::release(chip, 0, 5), Ok(()));
}

/// A buffer too small for an attribute answers the bytes that attribute needs
/// and writes no more than it was given.
#[test]
fn a_short_buffer_answers_the_bytes_the_attribute_needs() {
    let mut buffer = [0u8; 4];
    assert_eq!(
        manage::occupancy(0, &mut buffer),
        Fill::NoRoom(OCCUPANCY_BYTES)
    );
    assert_eq!(&buffer, b"0\n0\n");
}

/// A function the table does not carry answers that it is absent.
#[test]
fn an_absent_function_answers_absent() {
    let mut buffer = [0u8; 64];
    assert_eq!(manage::occupancy(8, &mut buffer), Fill::Absent);
    assert_eq!(manage::holders(8, &mut buffer), Fill::Absent);
    assert_eq!(manage::claim(8, 0, 1), Err(Refusal::Absent));
    assert_eq!(manage::holder(0, ELEMENTS), Err(Refusal::Absent));
}

/// `device_state` answers `1` for a hardware error, `0` for a function whose
/// heartbeat advances, and `1` for a function whose liveness was not read.
#[test]
fn device_state_answers_zero_only_for_a_function_it_read() {
    let advancing = Health::Heartbeat {
        first: 0x0000_1000,
        second: 0x0000_1001,
    };
    let stalled = Health::Heartbeat {
        first: 0x0000_1000,
        second: 0x0000_1000,
    };
    assert_eq!(manage::device_state(0, 0, advancing), Ok(0));
    assert_eq!(manage::device_state(0, 0, stalled), Ok(1));
    assert_eq!(manage::device_state(0, 0, Health::Unavailable), Ok(1));
    assert_eq!(manage::device_state(0, 0x0000_0001, advancing), Ok(1));
    assert_eq!(manage::device_state(8, 0, advancing), Err(Refusal::Absent));
}

/// The management device name is the one whose sysfs path this tree reads.
///
/// The kernel replaces `/` with `!` inside a kobject name, so the device named
/// `rngd/npu0mgmt` publishes `/sys/class/rngd_mgmt/rngd!npu0mgmt`.
#[test]
fn the_device_name_carries_the_path_this_tree_reads() {
    let mut buffer = [0u8; 64];
    let written = unsafe {
        furiosa_npu_driver_rngd_guest::manage::rngd_manage_device_name(
            0,
            buffer.as_mut_ptr(),
            buffer.len(),
        )
    };
    let written =
        usize::try_from(written).expect("the rendering answered a count");
    let name = core::str::from_utf8(&buffer[..written])
        .expect("the rendering is text");
    assert_eq!(name, "rngd/npu0mgmt");
    assert_eq!(
        format!("/sys/class/rngd_mgmt/{}", name.replace('/', "!")),
        "/sys/class/rngd_mgmt/rngd!npu0mgmt"
    );
}

/// The constant attributes carry the values the vendor record states, and the
/// version carries this driver's own name rather than the vendor's.
#[test]
fn the_constant_attributes_carry_their_recorded_values() {
    assert_eq!(manage::CLASS, "rngd_mgmt");
    assert_eq!(manage::HEALTH_ATTRIBUTE, "device_state");
    assert_eq!(manage::OCCUPANCY_ATTRIBUTE, "pe_occupancy");
    assert_eq!(manage::PLATFORM_TYPE, "FuriosaAI\n");
    assert_eq!(manage::DEVICE_TYPE, "RNGD\n");
    assert_eq!(manage::VERSION, "0.1.0, wasm-direct\n");
    assert!(!manage::VERSION.contains("2026.3.1"));
}

/// The element count is the one the vendor configuration states, and it is the
/// field count the reader requires.
#[test]
fn the_element_count_is_the_field_count_the_reader_requires() {
    assert_eq!(manage::elements(), Ok(8));
    assert_eq!(ELEMENTS, 8);
    assert_eq!(OCCUPANCY_BYTES, 16);
}

/// The kernel boundary carries a refusal as a negative code and a count as a
/// count, which is the shape a sysfs `show` answers.
#[test]
fn the_kernel_boundary_carries_a_refusal_as_a_code() {
    assert_eq!(Refusal::Absent.code(), -19);
    assert_eq!(Refusal::Held(1).code(), -16);
    assert_eq!(Refusal::NotHeld.code(), -22);
    assert_eq!(Refusal::Unsettled.code(), -11);
    assert_eq!(Fill::Wrote(16).code(), 16);
    assert_eq!(Fill::Absent.code(), -19);
    assert_eq!(manage::rngd_manage_elements(), 8);
    assert_eq!(manage::rngd_manage_device_state(0, 0), 1);
    assert_eq!(manage::rngd_manage_device_state_heartbeat(0, 0, 1, 2), 0);
    assert_eq!(manage::rngd_manage_holder(0, 0), 0);
}
