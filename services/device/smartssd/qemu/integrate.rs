// SPDX-License-Identifier: GPL-2.0-or-later
//! Connect Rust NVMe dispatch to the original QEMU implementation.
//!
//! The controller's native function bodies retain their upstream contents.
//! Selected entry points receive external linkage and generated Rust ABI
//! declarations. Namespace properties and lifecycle retain the existing ABI.

use std::{
    env, fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

fn run(command: &mut Command) {
    let output = command.output().expect("start build command");
    assert!(
        output.status.success(),
        "{command:?}\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn expose(source: String, name: &str) -> String {
    let needle = format!("{name}(");
    let mut edits = Vec::new();
    let mut definitions = 0;
    for (at, _) in source.match_indices(&needle) {
        let start = source[..at].rfind('\n').map_or(0, |p| p + 1);
        let prefix = &source[start..at];
        if !["static ", "void ", "uint16_t ", "bool ", "int ", "NvmeAtomic *"]
            .iter()
            .any(|p| prefix.starts_with(p))
            || prefix.contains(['(', ';', '{', '}'])
        {
            continue;
        }
        let end = at
            + source[at..]
                .find(')')
                .expect("C signature closing parenthesis")
            + 1;
        let rest = &source[end..];
        if rest.trim_start().starts_with(';') {
            let stop = end + rest.find(';').unwrap() + 1;
            edits.push((start, stop, String::new()));
        } else if rest.trim_start().starts_with('{') {
            definitions += 1;
            let linkage = prefix.strip_prefix("static ").unwrap_or(prefix);
            edits.push((
                start,
                at + name.len(),
                format!(
                    "{}{name}_native",
                    linkage.strip_prefix("inline ").unwrap_or(linkage)
                ),
            ));
        }
    }
    assert_eq!(definitions, 1, "one upstream definition of {name}");
    let mut output = source;
    for (start, end, replacement) in edits.into_iter().rev() {
        output.replace_range(start..end, &replacement);
    }
    output
}

fn publish(source: String, name: &str) -> String {
    expose(source, name).replacen(&format!("{name}_native("), &format!("{name}("), 1)
}

fn main() {
    let args = env::args_os().skip(1).collect::<Vec<_>>();
    assert_eq!(
        args.len(),
        3,
        "integrate QEMU_DIRECTORY COMPONENT_DIRECTORY CBINDGEN"
    );
    let qemu = Path::new(&args[0]);
    let component = Path::new(&args[1]);
    let directory = qemu.join("hw/nvme");
    let patch = fs::read_to_string(component.join("nvme.patch")).unwrap();
    if !fs::read_to_string(directory.join("nvme.h"))
        .unwrap()
        .contains("sigbpf_path")
    {
        run(Command::new("patch")
            .args(["-p1", "-i"])
            .arg(component.join("nvme.patch"))
            .current_dir(qemu));
    }
    if fs::read_to_string(directory.join("ctrl.c"))
        .unwrap()
        .contains("static uint16_t nvme_sigbpf_cmd(")
    {
        let controller_patch =
            patch.split_once("--- a/hw/nvme/meson.build").unwrap().0;
        let mut child = Command::new("patch")
            .args(["-R", "-p1"])
            .current_dir(qemu)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(controller_patch.as_bytes())
            .unwrap();
        assert!(child.wait().unwrap().success());
    }
    let mut controller = fs::read_to_string(directory.join("ctrl.c")).unwrap();
    if !controller.contains("nvme_io_cmd_native(") {
        for function in [
            "nvme_io_cmd",
            "nvme_admin_cmd",
            "nvme_cmd_effects",
            "nvme_identify_nslist_csi",
            "nvme_csi_supported",
            "nvme_attach_ns",
            "nvme_detach_ns",
            "nvme_ctrl_reset",
            "nvme_pci_reset",
        ] {
            controller = expose(controller, function);
        }
        let include = "#include \"nvme.h\"";
        assert_eq!(controller.matches(include).count(), 1);
        controller = controller.replacen(
            include,
            &format!("{include}\n#include \"sigbpf-exports.h\""),
            1,
        );
        fs::write(directory.join("ctrl.c"), controller).unwrap();
    }
    let mut namespace = fs::read_to_string(directory.join("ns.c")).unwrap();
    if !namespace.contains("nvme_ns_drain_native(") {
        namespace = expose(namespace, "nvme_ns_drain");
    }
    fs::write(
        directory.join("ns.c"),
        namespace.replace(
            "    ns->id_ns_ind.endgrpid = cpu_to_le16(ns->sigbpf ? 0 : 1);\n",
            "",
        ),
    )
    .unwrap();
    let mut controller = fs::read_to_string(directory.join("ctrl.c")).unwrap();
    for function in [
        "nvme_misc_cb",
        "nvme_check_dulbe",
        "nvme_abort",
        "nvme_enqueue_event",
        "nvme_clear_events",
        "nvme_enqueue_req_completion",
        "nvme_exit",
        "nvme_start_ctrl",
        "nvme_ns_hot_plug",
        "nvme_update_dsm_limits",
        "nvme_process_aers",
        "nvme_c2h",
        "nvme_smart_info",
        "nvme_smart_event",
        "nvme_format_ns_cb",
        "nvme_irq_assert",
        "nvme_irq_deassert",
        "nvme_free_cq",
        "nvme_init_ctrl",
        "nvme_create_sq",
        "nvme_free_sq",
        "nvme_process_sq",
    ] {
        if !controller.contains(&format!("{function}_native(")) {
            controller = expose(controller, function);
        }
    }
    for function in [
        "nvme_addr_read",
        "nvme_get_atomic",
        "nvme_atomic_write_check",
        "nvme_update_sq_tail",
        "nvme_update_sq_eventidx",
        "nvme_req_clear",
    ] {
        controller = publish(controller, function);
    }
    fs::write(directory.join("ctrl.c"), controller).unwrap();
    for name in [
        "sigbpf.rs",
        "consts.rs",
        "dispatch.rs",
        "copy.rs",
        "crypto.rs",
        "diagnostic.rs",
        "telemetry.rs",
        "persistent.rs",
        "namespace.rs",
        "firmware.rs",
        "interrupts.rs",
        "arbitration.rs",
        "power.rs",
        "sanitize.rs",
        "events.rs",
        "errors.rs",
        "execution.rs",
        "meson.build",
    ] {
        fs::copy(component.join(name), directory.join(name)).unwrap();
    }
    let config = directory.join("sigbpf-cbindgen.toml");
    fs::write(&config, "language = \"C\"\nno_includes = true\nusize_is_size_t = true\ndocumentation = false\ninclude_guard = \"SIGBPF_EXPORTS_H\"\n[export]\nitem_types = [\"functions\"]\nexclude = [\"nvme_sigbpf_open\", \"nvme_sigbpf_close\", \"nvme_sigbpf_reset\", \"nvme_sigbpf_call\", \"nvme_sigbpf_present\", \"nvme_sigbpf_reachability\", \"nvme_attach_ns\", \"__wrap_qcrypto_block_open\", \"__real_qcrypto_block_open\"]\n").unwrap();
    run(Command::new(&args[2])
        .arg(directory.join("sigbpf.rs"))
        .arg("--config")
        .arg(config)
        .arg("--output")
        .arg(directory.join("sigbpf-exports.h")));
    println!("Rust NVMe dispatch and generated ABI declarations installed");
}
