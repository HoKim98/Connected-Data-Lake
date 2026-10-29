use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-env-changed=SIGBPF_RDMA_ROOT");
    println!("cargo:rerun-if-env-changed=SIGBPF_BINDGEN");
    if env::var_os("CARGO_FEATURE_RDMA").is_none() {
        return;
    }
    let root = env::var_os("SIGBPF_RDMA_ROOT").map(PathBuf::from);
    let include = root.as_ref().map_or_else(
        || PathBuf::from("/usr/include"),
        |root| root.join("include"),
    );
    let header = include.join("infiniband/verbs.h");
    println!("cargo:rerun-if-changed={}", header.display());
    if let Some(root) = &root {
        println!(
            "cargo:rustc-link-search=native={}",
            root.join("lib").display()
        );
    }
    println!("cargo:rustc-link-lib=ibverbs");
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("rdma.rs");
    let status = Command::new(env::var_os("SIGBPF_BINDGEN").unwrap_or_else(|| "bindgen".into()))
        .arg(header)
        .args([
            "--allowlist-function", "ibv_(get_device_list|free_device_list|get_device_name|open_device|close_device|alloc_pd|dealloc_pd|create_cq|destroy_cq|create_comp_channel|destroy_comp_channel|get_cq_event|ack_cq_events|create_qp|destroy_qp|modify_qp|query_port|query_gid|reg_mr|dereg_mr)",
            "--allowlist-type", "ibv_(qp_attr|qp_attr_mask|qp_init_attr|send_wr|send_flags|recv_wr|access_flags|wc|port_attr|gid)",
            "--allowlist-var", "IBV_.*",
            "--no-layout-tests", "--no-doc-comments", "--no-derive-debug",
            "--no-prepend-enum-name", "--use-core", "--rust-target", "nightly",
            "--output",
        ])
        .arg(output)
        .arg("--")
        .arg(format!("-I{}", include.display()))
        .status()
        .expect("Rust RDMA ABI generation");
    assert!(status.success(), "Rust RDMA ABI generation");
}
