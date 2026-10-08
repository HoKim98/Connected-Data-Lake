//! Shared CLI settings and artifact preparation for example runners.

use std::{
    ffi::OsString,
    io,
    path::{Path, PathBuf},
    process::Command,
};

pub use clap;
use clap::Parser;

pub use self::consts::{ARCH, FAMILY, OS};

mod consts;
#[cfg(feature = "gui")]
pub mod gui;

/// Arguments for runners that dispatch their own subcommands.
#[derive(Parser)]
#[command(
    about = "Run the example; omitted arguments select the built-in demo"
)]
pub struct Arguments {
    /// Arguments after the program name, handed on unparsed.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub arguments: Vec<String>,
}

/// Answers the program name `runner` followed by the unparsed arguments.
pub fn arguments() -> Vec<String> {
    let mut result = vec!["runner".to_owned()];
    result.extend(Arguments::parse().arguments);
    result
}

/// Read an environment setting through clap, without consuming the runner CLI.
pub fn setting(key: &str) -> Result<String, io::Error> {
    let matches = clap::Command::new("settings")
        .arg(
            clap::Arg::new("value")
                .env(key.to_owned())
                .hide_env_values(true),
        )
        .try_get_matches_from(["settings"])
        .map_err(io::Error::other)?;
    matches.get_one::<String>("value").cloned().ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, format!("set {key} in .env"))
    })
}

/// Reads an environment setting through clap as an OS string.
pub fn setting_os(key: &str) -> Option<OsString> {
    let matches = clap::Command::new("settings")
        .arg(
            clap::Arg::new("value")
                .env(key.to_owned())
                .hide_env_values(true)
                .value_parser(clap::value_parser!(OsString)),
        )
        .get_matches_from(["settings"]);
    matches.get_one::<OsString>("value").cloned()
}

/// Answers `TMPDIR`, or `/tmp` when it is unset.
pub fn temporary_root() -> PathBuf {
    setting_os("TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"))
}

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

/// Answers the absolute Cargo target directory.
pub fn target() -> PathBuf {
    let path = setting_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| repository().join("target"));
    if path.is_absolute() {
        path
    } else {
        repository().join(path)
    }
}

/// Creates a fresh directory for the generated inputs of one example.
pub fn work_dir(name: &str) -> io::Result<PathBuf> {
    let root = setting_os("EXAMPLE_DATA_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| target().join("examples"));
    std::fs::create_dir_all(&root)?;
    for index in 0..1000 {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let path =
            root.join(format!("{name}-{}-{stamp}-{index}", std::process::id()));
        match std::fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other("could not allocate example directory"))
}

/// Builds a manifest in release mode into the shared target directory.
pub fn build(manifest: &str, options: &[&str]) -> io::Result<()> {
    let status =
        Command::new(setting_os("CARGO").unwrap_or_else(|| "cargo".into()))
            .current_dir(repository())
            .args(["build", "--release", "--manifest-path", manifest])
            .arg("--target-dir")
            .arg(target())
            .args(options)
            .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other("example prerequisite build failed"))
    }
}

/// Builds an example guest for `wasm32-unknown-unknown` and answers its
/// module path.
pub fn wasm(example: &str, stem: &str) -> io::Result<PathBuf> {
    build(
        &format!("examples/{example}/guest/Cargo.toml"),
        &["--target", "wasm32-unknown-unknown"],
    )?;
    Ok(target()
        .join("wasm32-unknown-unknown/release")
        .join(format!("{stem}.wasm")))
}

/// Arguments for runners that read their own subcommands as OS strings.
#[derive(Parser)]
#[command(disable_help_flag = true)]
struct OsArguments {
    /// Arguments after the program name, handed on unparsed.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    arguments: Vec<OsString>,
}

/// Answers the program name `runner` followed by the unparsed OS arguments.
pub fn arguments_os() -> std::vec::IntoIter<OsString> {
    let mut args = vec![OsString::from("runner")];
    args.extend(OsArguments::parse().arguments);
    args.into_iter()
}

/// Answers the canonical working directory.
pub fn working_directory() -> io::Result<PathBuf> {
    Path::new(".").canonicalize()
}

/// Discover variable names for environment audits; clap reads their values.
pub fn environment() -> std::vec::IntoIter<(OsString, OsString)> {
    let names = std::fs::read("/proc/self/environ")
        .expect("read process environment names");
    names
        .split(|&b| b == 0)
        .filter_map(|entry| {
            let index = entry.iter().position(|&b| b == b'=')?;
            let key = std::str::from_utf8(&entry[..index]).ok()?;
            setting_os(key).map(|value| (OsString::from(key), value))
        })
        .collect::<Vec<_>>()
        .into_iter()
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
