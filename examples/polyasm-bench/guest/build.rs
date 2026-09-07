//! Asks the invocation whether it named the file pair the ePipe stage
//! evaluates.
//!
//! The benchmark invocation stages a source and a sink and exports their paths,
//! and the guest is rebuilt per invocation, so the pair belongs in the compiled
//! constant rather than in a runtime argument that the measured stage would
//! have to read.  A `cargo check --workspace` is not that invocation, and a
//! build that stops there would make the guest a permanent workspace blocker,
//! so the absence answers as a `cfg` the stage can refuse under instead of as a
//! compile error.

fn main() {
    println!("cargo::rerun-if-env-changed=EPIPE_FS_SRC");
    println!("cargo::rerun-if-env-changed=EPIPE_FS_SINK");
    println!("cargo::rustc-check-cfg=cfg(epipe_fs_pair)");
    if ::std::env::var_os("EPIPE_FS_SRC").is_some()
        && ::std::env::var_os("EPIPE_FS_SINK").is_some()
    {
        println!("cargo::rustc-cfg=epipe_fs_pair");
    }
}
