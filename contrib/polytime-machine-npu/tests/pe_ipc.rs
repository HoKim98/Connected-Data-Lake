use polytime_machine_npu::arch::furiosa::rngd::transport::ipc_command;

#[test]
fn driver_descriptor_has_separate_capacity_and_input_lengths() {
    let (opcode, command) = ipc_command(0x1234_5678, 1024, 24).unwrap();
    assert_eq!(opcode, 0);
    assert_eq!(
        command,
        [0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0, 0, 4, 24, 0, 0, 0, 0, 0]
    );
}

#[test]
fn ring_header_leaves_at_most_125_payload_words() {
    assert!(ipc_command(0x1000, 1000, 1000).is_ok());
    assert!(ipc_command(0x1000, 1008, 1008).is_err());
    for (address, capacity, input) in [
        (0, 24, 24),
        (0x1001, 24, 24),
        (u64::MAX - 7, 24, 24),
        (0x1000, 16, 24),
        (0x1000, 24, 0),
        (0x1000, 24, 23),
        (0x1000, 25, 24),
    ] {
        assert!(ipc_command(address, capacity, input).is_err());
    }
}
