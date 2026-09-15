//! Shared CLI settings and artifact preparation for example runners.
pub use clap;
use clap::Parser;
use std::{
    ffi::OsString,
    io,
    path::{Path, PathBuf},
    process::Command,
};

/// Arguments for runners that dispatch their own subcommands.
#[derive(Parser)]
#[command(
    about = "Run the example; omitted arguments select the built-in demo"
)]
pub struct Arguments {
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub arguments: Vec<String>,
}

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
    matches
        .get_one::<String>("value")
        .cloned()
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("set {key} in .env"),
            )
        })
}

pub fn setting_os(key: &str) -> Option<OsString> {
    let matches = clap::Command::new("settings")
        .arg(
            clap::Arg::new("value")
                .env(key.to_owned())
                .hide_env_values(true)
                .value_parser(clap::value_parser!(OsString)),
        )
        .get_matches_from(["settings"]);
    matches
        .get_one::<OsString>("value")
        .cloned()
}

pub fn temporary_root() -> PathBuf {
    setting_os("TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"))
}

pub fn current_executable() -> io::Result<PathBuf> {
    std::fs::read_link("/proc/self/exe")
}

pub fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repository directory")
}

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

pub fn wasm(example: &str, stem: &str) -> io::Result<PathBuf> {
    build(
        &format!("examples/{example}/guest/Cargo.toml"),
        &["--target", "wasm32-unknown-unknown"],
    )?;
    Ok(target()
        .join("wasm32-unknown-unknown/release")
        .join(format!("{stem}.wasm")))
}

#[derive(Parser)]
#[command(disable_help_flag = true)]
struct OsArguments {
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    arguments: Vec<OsString>,
}
pub fn arguments_os() -> std::vec::IntoIter<OsString> {
    let mut args = vec![OsString::from("runner")];
    args.extend(OsArguments::parse().arguments);
    args.into_iter()
}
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
pub fn split_paths(value: &std::ffi::OsStr) -> std::vec::IntoIter<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    value
        .as_bytes()
        .split(|&b| b == b':')
        .map(|b| PathBuf::from(std::ffi::OsStr::from_bytes(b)))
        .collect::<Vec<_>>()
        .into_iter()
}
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
pub const OS: &str = if cfg!(target_os = "linux") {
    "linux"
} else {
    "unknown"
};
pub const ARCH: &str = if cfg!(target_arch = "x86_64") {
    "x86_64"
} else if cfg!(target_arch = "aarch64") {
    "aarch64"
} else {
    "unknown"
};
pub const FAMILY: &str = "unix";

#[cfg(feature = "gui")]
pub mod gui;
