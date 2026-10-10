//! The guest library compiled into a PolyASM image by a PolyASM toolchain.

use std::{
    io,
    path::{Path, PathBuf},
    process::Command,
};

use crate::consts::{GUEST_CODEGEN, GUEST_IMAGE, GUEST_PACKAGE, GUEST_TARGET};

/// Builds the guest image with `cargo` on `toolchain` into `build_dir` and
/// answers its path in `artifact_dir`.
pub fn build(
    cargo: &Path,
    toolchain: &str,
    build_dir: &Path,
    artifact_dir: &Path,
) -> io::Result<PathBuf> {
    let status = Command::new(cargo)
        .arg(format!("+{toolchain}"))
        .args(["-Z", "unstable-options", "build", "--release", "--lib"])
        .args(["--package", GUEST_PACKAGE, "--target", GUEST_TARGET])
        .arg("--config")
        .arg(format!(
            "target.{GUEST_TARGET}.rustflags=[\"{GUEST_CODEGEN}\"]"
        ))
        .arg("--target-dir")
        .arg(build_dir)
        .arg("--artifact-dir")
        .arg(artifact_dir)
        .status()?;
    if !status.success() {
        return Err(io::Error::other(format!(
            "the {toolchain} toolchain stopped on the guest with {status}"
        )));
    }
    Ok(artifact_dir.join(GUEST_IMAGE))
}
