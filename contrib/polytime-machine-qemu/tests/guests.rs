//! Real Linux ELF execution and complete bare-metal board execution.
//!
//! Rust's integrated assembler builds the non-native fixtures. The binaries
//! use no libc, loader, OS service in bare-metal mode, or external runtime.

#![cfg(target_os = "linux")]

use std::{
    ffi::CString, fs, os::unix::ffi::OsStrExt, path::Path, process::Command,
    time::Duration,
};

use polytime_machine_qemu::{
    Acceleration, Architecture, Boot, Limits, Status, System, User,
};

struct Fixture<'a> {
    target: &'a str,
    linker: &'a str,
    address: &'a str,
    assembly: &'a str,
}

fn build(fixture: Fixture<'_>, directory: &Path) -> CString {
    let source = directory.join("guest.rs");
    let image = directory.join("guest.elf");
    fs::write(&source, format!(r##"#![no_std]
#![no_main]
core::arch::global_asm!(r#"{}"#);
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {{ loop {{ core::hint::spin_loop(); }} }}
"##, fixture.assembly)).unwrap();
    let output = Command::new("rustc")
        .arg(source)
        .args([
            "--edition=2024",
            "--target",
            fixture.target,
            "-C",
            "panic=abort",
            "-C",
            "relocation-model=static",
            "-C",
            "opt-level=2",
        ])
        .args(["-C", &format!("linker={}", fixture.linker)])
        .args([
            "-C",
            "link-arg=-nostdlib",
            "-C",
            "link-arg=-static",
            "-C",
            "link-arg=-no-pie",
        ])
        .args(["-C", &format!("link-arg=-Wl,-Ttext={}", fixture.address)])
        .arg("-o")
        .arg(&image)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    CString::new(image.as_os_str().as_bytes()).unwrap()
}

#[test]
fn linux_x86_64_executes_an_elf_and_captures_its_answer() {
    let directory = tempfile::tempdir().unwrap();
    let image = build(
        Fixture {
            target: "x86_64-unknown-linux-gnu",
            linker: "x86_64-linux-gnu-gcc",
            address: "0x401000",
            assembly: r#".section .text
.global _start
_start:
    mov eax, 1
    mov edi, 1
    lea rsi, [rip + message]
    mov edx, 8
    syscall
    mov eax, 60
    mov edi, 42
    syscall
message: .ascii "polyqemu"
"#,
        },
        directory.path(),
    );
    let output = user(Architecture::X86_64, &image).command().run().unwrap();
    assert_eq!(output.status, Status::Exited(42), "{output:?}");
    assert_eq!(output.stdout, b"polyqemu");
}

#[test]
fn linux_aarch64_executes_an_elf_and_captures_its_answer() {
    let directory = tempfile::tempdir().unwrap();
    let image = build(
        Fixture {
            target: "aarch64-unknown-linux-gnu",
            linker: "aarch64-linux-gnu-gcc",
            address: "0x401000",
            assembly: r#".section .text
.global _start
_start:
    mov x0, #1
    adr x1, message
    mov x2, #8
    mov x8, #64
    svc #0
    mov x0, #42
    mov x8, #93
    svc #0
message: .ascii "polyqemu"
"#,
        },
        directory.path(),
    );
    let output = user(Architecture::Aarch64, &image).command().run().unwrap();
    assert_eq!(output.status, Status::Exited(42), "{output:?}");
    assert_eq!(output.stdout, b"polyqemu");
}

#[test]
fn linux_riscv64_executes_an_elf_and_captures_its_answer() {
    let directory = tempfile::tempdir().unwrap();
    let image = build(
        Fixture {
            target: "riscv64gc-unknown-linux-gnu",
            linker: "riscv64-linux-gnu-gcc",
            address: "0x11000",
            assembly: r#".section .text
.option norelax
.global _start
_start:
    li a0, 1
    la a1, message
    li a2, 8
    li a7, 64
    ecall
    li a0, 42
    li a7, 93
    ecall
message: .ascii "polyqemu"
"#,
        },
        directory.path(),
    );
    let output = user(Architecture::Riscv64, &image).command().run().unwrap();
    assert_eq!(output.status, Status::Exited(42), "{output:?}");
    assert_eq!(output.stdout, b"polyqemu");
}

fn user(architecture: Architecture, image: &std::ffi::CStr) -> User<'_> {
    User {
        architecture,
        executable: None,
        image,
        arguments: &[],
        environment: &[],
        input: &[],
        sysroot: None,
        cpu: None,
        limits: Limits::default(),
    }
}

fn system(architecture: Architecture, boot: Boot<'_>) -> System<'_> {
    System {
        architecture,
        executable: None,
        board: None,
        cpu: None,
        acceleration: Acceleration::Tcg,
        memory_mib: 128,
        processors: 1,
        boot,
        bios: None,
        semihosting: false,
        devices: &[],
        arguments: &[],
        environment: &[],
        input: &[],
        limits: Limits {
            timeout: Duration::from_secs(10),
            output_bytes: 1024 * 1024,
        },
    }
}

#[test]
fn bare_metal_x86_64_board_boots_a_disk_and_reaches_the_exit_device() {
    let directory = tempfile::tempdir().unwrap();
    // BIOS hands control to this real-mode sector. OUT writes 42 to the
    // isa-debug-exit device, whose process status is (42 << 1) | 1.
    let mut bytes = vec![0u8; 1024 * 1024];
    bytes[..8].copy_from_slice(&[0xba, 0xf4, 0x00, 0xb8, 42, 0x00, 0xef, 0xf4]);
    bytes[510..512].copy_from_slice(&[0x55, 0xaa]);
    let path = directory.path().join("disk,with,commas.raw");
    fs::write(&path, &bytes).unwrap();
    let image = CString::new(path.as_os_str().as_bytes()).unwrap();
    let mut request =
        system(Architecture::X86_64, Boot::Disk { image: &image });
    request.devices = &[c"isa-debug-exit,iobase=0xf4,iosize=0x04"];
    let output = request.command().unwrap().run().unwrap();
    assert_eq!(output.status, Status::Exited(85), "{output:?}");
    assert_eq!(fs::read(path).unwrap(), bytes);
}

#[test]
fn bare_metal_aarch64_board_executes_semihosting_without_an_os() {
    let directory = tempfile::tempdir().unwrap();
    let image = build(
        Fixture {
            target: "aarch64-unknown-linux-gnu",
            linker: "aarch64-linux-gnu-gcc",
            address: "0x40080000",
            assembly: r#".section .text
.global _start
_start:
    mov x0, #4
    adr x1, message
    hlt #0xf000
    mov x0, #0x20
    adr x1, result
    hlt #0xf000
    b .
.balign 8
result: .quad 0x20026, 42
message: .asciz "polyqemu-bare-metal"
"#,
        },
        directory.path(),
    );
    let mut request = system(
        Architecture::Aarch64,
        Boot::Kernel {
            image: &image,
            initrd: None,
            append: None,
        },
    );
    request.semihosting = true;
    let output = request.command().unwrap().run().unwrap();
    assert_eq!(output.status, Status::Exited(42), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("polyqemu-bare-metal")
    );
}

#[test]
fn bare_metal_riscv64_board_executes_semihosting_without_an_os() {
    let directory = tempfile::tempdir().unwrap();
    let image = build(
        Fixture {
            target: "riscv64gc-unknown-linux-gnu",
            linker: "riscv64-linux-gnu-gcc",
            address: "0x80000000",
            assembly: r#".section .text
.option norelax
.option norvc
.global _start
_start:
    li a0, 4
    la a1, message
    slli zero, zero, 0x1f
    ebreak
    srai zero, zero, 7
    li a0, 0x20
    la a1, result
    slli zero, zero, 0x1f
    ebreak
    srai zero, zero, 7
    j .
.balign 8
result: .quad 0x20026, 42
message: .asciz "polyqemu-bare-metal"
"#,
        },
        directory.path(),
    );
    let mut request = system(
        Architecture::Riscv64,
        Boot::Kernel {
            image: &image,
            initrd: None,
            append: None,
        },
    );
    request.bios = Some(c"none");
    request.semihosting = true;
    let output = request.command().unwrap().run().unwrap();
    assert_eq!(output.status, Status::Exited(42), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("polyqemu-bare-metal")
    );
}
