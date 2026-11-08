//! The guest library compiled into a PolyASM image by a PolyASM toolchain.

use std::{
    fs, io,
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
        .args(["rustc", "--release", "--lib", "--crate-type", "cdylib"])
        .args(["--package", GUEST_PACKAGE, "--target", GUEST_TARGET])
        .arg("-Zbuild-std=core,alloc")
        .arg("--config")
        .arg(format!(
            "target.{GUEST_TARGET}.rustflags=[\"{GUEST_CODEGEN}\"]"
        ))
        .arg("--target-dir")
        .arg(build_dir)
        .status()?;
    if !status.success() {
        return Err(io::Error::other(format!(
            "the {toolchain} toolchain stopped on the guest with {status}"
        )));
    }
    let built = build_dir.join(GUEST_TARGET).join("release");
    fs::create_dir_all(artifact_dir)?;
    fs::copy(built.join(GUEST_IMAGE), artifact_dir.join(GUEST_IMAGE))?;
    Ok(artifact_dir.join(GUEST_IMAGE))
}
