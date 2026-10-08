//! Shared paths, builds and host facts for example runners; every value a
//! helper uses arrives as a parameter from the runner's own clap parse.

use std::{
    ffi::OsString,
    io,
    path::{Path, PathBuf},
    process::Command,
};

pub use clap;

pub use self::consts::{ARCH, FAMILY, OS};

mod consts;

/// Answers the path of the running executable.
pub fn current_executable() -> io::Result<PathBuf> {
    std::fs::read_link("/proc/self/exe")
}

/// Answers the repository root directory.
pub fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repository directory")
}

/// Answers the absolute Cargo target directory `path`; a relative path starts
/// at the repository root.
pub fn target(path: &Path) -> PathBuf {
    repository().join(path)
}

/// Builds `manifest` in release mode with `options` through `cargo` into the
/// target directory `target`.
pub fn build(
    cargo: &Path,
    target: &Path,
    manifest: &str,
    options: &[&str],
) -> io::Result<()> {
    let status = Command::new(cargo)
        .current_dir(repository())
        .args(["build", "--release", "--manifest-path", manifest])
        .arg("--target-dir")
        .arg(self::target(target))
        .args(options)
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other("example prerequisite build failed"))
    }
}

/// Answers the canonical working directory.
pub fn working_directory() -> io::Result<PathBuf> {
    Path::new(".").canonicalize()
}

/// Splits a colon-separated path list.
pub fn split_paths(value: &std::ffi::OsStr) -> std::vec::IntoIter<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    value
        .as_bytes()
        .split(|&b| b == b':')
        .map(|b| PathBuf::from(std::ffi::OsStr::from_bytes(b)))
        .collect::<Vec<_>>()
        .into_iter()
}

/// Joins paths into one colon-separated list.
pub fn join_paths<I, P>(paths: I) -> io::Result<OsString>
where
    I: IntoIterator<Item = P>,
    P: AsRef<std::ffi::OsStr>,
{
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let mut bytes = Vec::new();
    for (index, path) in paths.into_iter().enumerate() {
        let path = path.as_ref().as_bytes();
        if path.contains(&b':') {
            return Err(io::Error::other("path contains separator"));
        }
        if index > 0 {
            bytes.push(b':');
        }
        bytes.extend_from_slice(path);
    }
    Ok(OsString::from_vec(bytes))
}
