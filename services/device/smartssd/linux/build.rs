// SPDX-License-Identifier: GPL-2.0
//! Build the Rust Computational Programs mapping entry in native NVMe modules.
//! Usage: build COMPONENT LINUX_SOURCE HEADERS RUSTC CBINDGEN

use std::{env, fs, io, path::Path, process::Command};

fn run(command: &mut Command) -> io::Result<String> {
    let output = command.output()?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if output.status.success() {
        Ok(text)
    } else {
        Err(io::Error::other(text))
    }
}

fn main() -> io::Result<()> {
    let args = env::args_os().skip(1).collect::<Vec<_>>();
    assert_eq!(
        args.len(),
        5,
        "build COMPONENT LINUX_SOURCE HEADERS RUSTC CBINDGEN"
    );
    let component = fs::canonicalize(&args[0])?;
    let source = fs::canonicalize(&args[1])?;
    let headers = fs::canonicalize(&args[2])?;
    let rustc = fs::canonicalize(&args[3])?;
    let host = source.join("drivers/nvme/host");
    let common = fs::read_dir(headers.parent().unwrap())?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| {
            p.file_name().is_some_and(|n| {
                n.to_string_lossy()
                    .starts_with("linux-hwe-7.0-headers-7.0.0-38")
            })
        })
        .expect("matching common headers");
    fs::create_dir_all(host.join("include/linux"))?;
    fs::copy(
        source.join("include/linux/nvme.h"),
        host.join("include/linux/nvme.h"),
    )?;
    let ioctl = host.join("ioctl.c");
    let mut native = fs::read_to_string(&ioctl)?;
    let original = "static int nvme_map_user_request(";
    if native.contains(original) {
        assert_eq!(native.matches(original).count(), 1);
        native =
            native.replacen(original, "int nvme_map_user_request_native(", 1);
        native = native.replacen(
            "#include \"nvme.h\"",
            "#include \"nvme.h\"\n#include \"sigbpf-exports.h\"",
            1,
        );
        fs::write(ioctl, native)?;
    }
    fs::copy(
        component.join("programs.rs"),
        host.join("sigbpf_programs.rs"),
    )?;
    let make = host.join("Makefile");
    let mut content = fs::read_to_string(&make)?;
    if !content.contains("sigbpf_programs.o") {
        content.push_str("\nnvme-core-y += sigbpf_programs.o\nccflags-y += -include $(src)/include/linux/nvme.h\n");
        fs::write(make, content)?;
    }
    let config = host.join("sigbpf-cbindgen.toml");
    fs::write(
        &config,
        "language = \"C\"\nno_includes = true\ndocumentation = false\ninclude_guard = \"SIGBPF_NVME_EXPORTS_H\"\n[export]\nitem_types = [\"functions\"]\n[export.rename]\nrequest = \"struct request\"\niov_iter = \"struct iov_iter\"\n",
    )?;
    let mut log = run(Command::new(&args[4])
        .arg(host.join("sigbpf_programs.rs"))
        .arg("--config")
        .arg(config)
        .arg("--output")
        .arg(host.join("sigbpf-exports.h")))?;
    let bindgen = if Path::new("/usr/bin/bindgen-0.65").exists() {
        "/usr/bin/bindgen-0.65"
    } else {
        "bindgen"
    };
    let mut bindings = Command::new(bindgen);
    bindings
        .arg(host.join("nvme.h"))
        .args([
            "--use-core",
            "--wrap-unsafe-ops",
            "--ctypes-prefix",
            "core::ffi",
            "--no-layout-tests",
            "--no-doc-comments",
            "--no-derive-debug",
            "--no-derive-default",
            "--allowlist-type",
            "^(request|nvme_request|nvme_ns|iov_iter)$",
            "--output",
        ])
        .arg(host.join("nvme-bindings.rs"))
        .args([
            "--",
            "-fms-extensions",
            "-fno-builtin",
            "-D__KERNEL__",
            "-D__BINDGEN__",
            "-DMODULE",
        ]);
    for include in [
        "linux/compiler-version.h",
        "linux/kconfig.h",
        "linux/compiler_types.h",
    ] {
        bindings
            .arg("-include")
            .arg(common.join("include").join(include));
    }
    bindings
        .arg("-include")
        .arg(host.join("include/linux/nvme.h"));
    for include in [
        common.join("arch/x86/include"),
        headers.join("arch/x86/include/generated"),
        common.join("include"),
        headers.join("include"),
        common.join("arch/x86/include/uapi"),
        headers.join("arch/x86/include/generated/uapi"),
        common.join("include/uapi"),
        headers.join("include/generated/uapi"),
    ] {
        bindings.arg("-I").arg(include);
    }
    log.push_str(&run(&mut bindings)?);
    log.push_str(&run(Command::new("make")
        .arg("-C")
        .arg(headers)
        .arg(format!("M={}", host.display()))
        .arg(format!("RUSTC={}", rustc.display()))
        .args([
            "CONFIG_NVME_FABRICS=n",
            "CONFIG_NVME_RDMA=n",
            "CONFIG_NVME_FC=n",
            "CONFIG_NVME_TCP=n",
            "CONFIG_NVME_APPLE=n",
            "modules",
            "-j8",
        ])
        .env("RUSTC_BOOTSTRAP", "1"))?);
    fs::write(source.join("rust-nvme-build.log"), log)?;
    println!("{}", host.display());
    Ok(())
}
