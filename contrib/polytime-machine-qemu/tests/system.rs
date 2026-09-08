use polytime_machine_qemu::{Acceleration, Architecture, Boot, Limits, System};
use wasm_direct_core::error::ErrorKind;

fn arguments(system: &System<'_>) -> Vec<Vec<u8>> {
    system
        .command()
        .unwrap()
        .arguments
        .iter()
        .map(|argument| argument.as_bytes().to_vec())
        .collect()
}

#[test]
fn kernel_boot_constructs_a_headless_aarch64_board() {
    let system = System {
        architecture: Architecture::Aarch64,
        executable: None,
        board: None,
        cpu: Some(c"cortex-a72"),
        acceleration: Acceleration::Tcg,
        memory_mib: 512,
        processors: 4,
        boot: Boot::Kernel {
            image: c"/kernel",
            initrd: Some(c"/initrd"),
            append: Some(c"console=ttyAMA0"),
        },
        bios: Some(c"none"),
        semihosting: true,
        devices: &[c"virtio-rng-pci"],
        arguments: &[c"-S"],
        environment: &[c"QEMU_AUDIO_DRV=none"],
        input: b"serial input",
        limits: Limits::default(),
    };
    let command = system.command().unwrap();
    assert_eq!(
        command.executable.as_bytes(),
        b"/usr/bin/qemu-system-aarch64"
    );
    assert_eq!(command.environment[0].as_bytes(), b"QEMU_AUDIO_DRV=none");
    assert_eq!(command.input, b"serial input");
    assert_eq!(
        command
            .arguments
            .iter()
            .map(|argument| argument.as_bytes())
            .collect::<Vec<_>>(),
        [
            b"-machine".as_slice(),
            b"virt",
            b"-accel",
            b"tcg",
            b"-display",
            b"none",
            b"-monitor",
            b"none",
            b"-serial",
            b"stdio",
            b"-no-reboot",
            b"-nic",
            b"none",
            b"-m",
            b"512",
            b"-smp",
            b"4",
            b"-cpu",
            b"cortex-a72",
            b"-bios",
            b"none",
            b"-kernel",
            b"/kernel",
            b"-initrd",
            b"/initrd",
            b"-append",
            b"console=ttyAMA0",
            b"-semihosting-config",
            b"enable=on,target=native",
            b"-device",
            b"virtio-rng-pci",
            b"-S",
        ]
    );
}

#[test]
fn disk_boot_is_a_snapshot_and_escapes_option_commas() {
    let system = System {
        architecture: Architecture::Riscv64,
        executable: Some(c"/custom/qemu"),
        board: Some(c"custom-board"),
        cpu: None,
        acceleration: Acceleration::Kvm,
        memory_mib: 128,
        processors: 1,
        boot: Boot::Disk {
            image: c"/disk,one.raw",
        },
        bios: None,
        semihosting: false,
        devices: &[],
        arguments: &[],
        environment: &[],
        input: &[],
        limits: Limits::default(),
    };
    let command = system.command().unwrap();
    assert_eq!(command.executable.as_bytes(), b"/custom/qemu");
    let arguments = arguments(&system);
    assert!(
        arguments
            .windows(2)
            .any(|pair| pair[0] == b"-machine" && pair[1] == b"custom-board")
    );
    assert!(
        arguments
            .windows(2)
            .any(|pair| pair[0] == b"-accel" && pair[1] == b"kvm")
    );
    assert!(arguments.windows(2).any(|pair| pair[0] == b"-drive"
        && pair[1] == b"format=raw,file=/disk,,one.raw"));
    assert!(arguments.iter().any(|argument| argument == b"-snapshot"));
}

#[test]
fn firmware_and_resource_validation_reject_ambiguous_commands() {
    let mut system = System {
        architecture: Architecture::X86_64,
        executable: None,
        board: None,
        cpu: None,
        acceleration: Acceleration::Tcg,
        memory_mib: 64,
        processors: 1,
        boot: Boot::Firmware {
            image: c"/firmware",
        },
        bios: Some(c"/second-firmware"),
        semihosting: false,
        devices: &[],
        arguments: &[],
        environment: &[],
        input: &[],
        limits: Limits::default(),
    };
    assert_eq!(
        system.command().unwrap_err().kind(),
        &ErrorKind::InvalidInput
    );
    system.bios = None;
    system.processors = 0;
    assert_eq!(
        system.command().unwrap_err().kind(),
        &ErrorKind::InvalidInput
    );
    system.processors = 1;
    system.memory_mib = 0;
    assert_eq!(
        system.command().unwrap_err().kind(),
        &ErrorKind::InvalidInput
    );
}
