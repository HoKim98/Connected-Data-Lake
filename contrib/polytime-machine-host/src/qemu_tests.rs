//! The same emitted-code canaries, entered through the separate VM runner.

use std::{ffi::CString, os::unix::ffi::OsStrExt, time::Duration};

use polytime_machine_qemu::{Architecture, Limits, User};

#[test]
fn qemu_runs_the_architecture_emission_tests() {
    #[cfg(target_arch = "aarch64")]
    let (architecture, sysroot) =
        (Architecture::Aarch64, c"/usr/aarch64-linux-gnu");
    #[cfg(target_arch = "riscv64")]
    let (architecture, sysroot) =
        (Architecture::Riscv64, c"/usr/riscv64-linux-gnu");
    #[cfg(target_arch = "x86_64")]
    let (architecture, sysroot) = (Architecture::X86_64, c"/");
    let image =
        CString::new(std::env::current_exe().unwrap().as_os_str().as_bytes())
            .unwrap();
    let output = User {
        architecture,
        executable: None,
        image: &image,
        arguments: &[c"arch::", c"--test-threads=1"],
        environment: &[c"RUST_MIN_STACK=8388608"],
        input: &[],
        sysroot: Some(sysroot),
        cpu: None,
        limits: Limits {
            timeout: Duration::from_secs(120),
            output_bytes: 1024 * 1024,
        },
    }
    .command()
    .run()
    .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = std::string::String::from_utf8(output.stdout).unwrap();
    assert!(report.contains("test result: ok."), "{report}");
    assert!(!report.contains("ok. 0 passed"), "{report}");
}
