//! Boot a supplied Linux kernel and execute a Rust initramfs process.

#![cfg(target_os = "linux")]

use std::{
    ffi::CString, fs, os::unix::ffi::OsStrExt, process::Command, time::Duration,
};

use polytime_machine_qemu::{
    Acceleration, Architecture, Boot, Limits, Status, System,
};

struct Entry<'a> {
    archive: &'a mut Vec<u8>,
    name: &'a str,
    mode: u32,
    contents: &'a [u8],
    device_major: u32,
    device_minor: u32,
}

fn append(entry: Entry<'_>) {
    let fields = [
        1,
        entry.mode,
        0,
        0,
        1,
        0,
        u32::try_from(entry.contents.len()).unwrap(),
        0,
        0,
        entry.device_major,
        entry.device_minor,
        u32::try_from(entry.name.len() + 1).unwrap(),
        0,
    ];
    entry.archive.extend_from_slice(b"070701");
    for field in fields {
        entry
            .archive
            .extend_from_slice(format!("{field:08x}").as_bytes());
    }
    entry.archive.extend_from_slice(entry.name.as_bytes());
    entry.archive.push(0);
    entry
        .archive
        .resize(entry.archive.len().next_multiple_of(4), 0);
    entry.archive.extend_from_slice(entry.contents);
    entry
        .archive
        .resize(entry.archive.len().next_multiple_of(4), 0);
}

#[test]
#[ignore = "requires POLYTIME_QEMU_TEST_KERNEL to name a readable x86_64 Linux kernel"]
fn linux_kernel_executes_rust_init_and_powers_off() {
    let kernel = std::env::var_os("POLYTIME_QEMU_TEST_KERNEL")
        .expect("POLYTIME_QEMU_TEST_KERNEL must name a readable Linux kernel");
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("init.rs");
    let executable = directory.path().join("init");
    fs::write(
        &source,
        r##"#![no_std]
#![no_main]
core::arch::global_asm!(r#"
.section .text
.global _start
_start:
    mov eax, 1
    mov edi, 1
    lea rsi, [rip + message]
    mov edx, 23
    syscall
    mov eax, 169
    mov edi, 0xfee1dead
    mov esi, 0x28121969
    mov edx, 0x4321fedc
    xor r10d, r10d
    syscall
    ud2
message: .ascii "polyqemu-linux-init-ok\r\n"
"#);
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! { loop { core::hint::spin_loop(); } }
"##,
    )
    .unwrap();
    let compiled = Command::new("rustc")
        .arg(source)
        .args([
            "--edition=2024",
            "--target=x86_64-unknown-linux-gnu",
            "-Cpanic=abort",
            "-Crelocation-model=static",
            "-Clinker=x86_64-linux-gnu-gcc",
            "-Clink-arg=-nostdlib",
            "-Clink-arg=-static",
            "-Clink-arg=-no-pie",
        ])
        .arg("-o")
        .arg(&executable)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let mut archive = Vec::new();
    append(Entry {
        archive: &mut archive,
        name: "dev",
        mode: 0o040755,
        contents: &[],
        device_major: 0,
        device_minor: 0,
    });
    append(Entry {
        archive: &mut archive,
        name: "dev/console",
        mode: 0o020600,
        contents: &[],
        device_major: 5,
        device_minor: 1,
    });
    append(Entry {
        archive: &mut archive,
        name: "init",
        mode: 0o100755,
        contents: &fs::read(executable).unwrap(),
        device_major: 0,
        device_minor: 0,
    });
    append(Entry {
        archive: &mut archive,
        name: "TRAILER!!!",
        mode: 0,
        contents: &[],
        device_major: 0,
        device_minor: 0,
    });
    let initramfs = directory.path().join("init.cpio");
    fs::write(&initramfs, archive).unwrap();
    let kernel = CString::new(kernel.as_bytes()).unwrap();
    let initramfs = CString::new(initramfs.as_os_str().as_bytes()).unwrap();
    let output = System {
        architecture: Architecture::X86_64,
        executable: None,
        board: None,
        cpu: Some(c"max"),
        acceleration: Acceleration::Tcg,
        memory_mib: 512,
        processors: 1,
        boot: Boot::Kernel {
            image: &kernel,
            initrd: Some(&initramfs),
            append: Some(c"console=ttyS0 panic=-1 rdinit=/init"),
        },
        bios: None,
        semihosting: false,
        devices: &[],
        arguments: &[],
        environment: &[],
        input: &[],
        limits: Limits {
            timeout: Duration::from_secs(30),
            output_bytes: 2 * 1024 * 1024,
        },
    }
    .command()
    .unwrap()
    .run()
    .unwrap();
    assert_eq!(output.status, Status::Exited(0), "{output:?}");
    let console = String::from_utf8_lossy(&output.stdout);
    assert!(console.contains("polyqemu-linux-init-ok"), "{console}");
    assert!(console.contains("Power down"), "{console}");
}
