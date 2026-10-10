//! Directories and builds of the web example prerequisites, from the settings
//! each runner parses.

use std::{
    io,
    path::{Path, PathBuf},
};

use crate::consts::workspace::WORK_DIR_ATTEMPTS;

/// Answers the root of the generated example inputs: `data`, or `examples`
/// inside the target directory `target` when `data` is absent.
pub fn data_root(data: Option<PathBuf>, target: &Path) -> PathBuf {
    data.unwrap_or_else(|| {
        wasm_direct_example_base::target(target).join("examples")
    })
}

/// Creates a fresh directory for the generated inputs of the example `name`
/// under `root`.
pub fn work_dir(root: &Path, name: &str) -> io::Result<PathBuf> {
    std::fs::create_dir_all(root)?;
    for index in 0..WORK_DIR_ATTEMPTS {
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
    Err(io::Error::other(
        "every example directory name of this process is taken",
    ))
}

/// The tools and directories a web example runner prepares its inputs with.
#[derive(Clone, Debug)]
pub struct Workspace {
    /// Cargo executable that builds the prerequisites.
    pub cargo: PathBuf,
    /// Absolute Cargo target directory.
    pub target: PathBuf,
    /// Root of the generated example inputs.
    pub data: PathBuf,
}

impl Workspace {
    /// Answers the workspace that builds with `cargo` into the target
    /// directory `target` and keeps generated inputs under `data`, or under
    /// `examples` inside the target directory when `data` is absent.
    pub fn new(cargo: PathBuf, target: &Path, data: Option<PathBuf>) -> Self {
        Self {
            cargo,
            target: wasm_direct_example_base::target(target),
            data: data_root(data, target),
        }
    }

    /// Creates a fresh directory for the generated inputs of the example
    /// `name`.
    pub fn work_dir(&self, name: &str) -> io::Result<PathBuf> {
        work_dir(&self.data, name)
    }

    /// Builds `manifest` in release mode with `options` into the target
    /// directory.
    pub fn build(&self, manifest: &str, options: &[&str]) -> io::Result<()> {
        wasm_direct_example_base::build(
            &self.cargo,
            &self.target,
            manifest,
            options,
        )
    }

    /// Answers the release executable `name` of the target directory.
    pub fn release(&self, name: &str) -> PathBuf {
        self.target.join("release").join(name)
    }

    /// Builds the guest of `example` for `wasm32-unknown-unknown` and answers
    /// its module `stem`.
    pub fn wasm(&self, example: &str, stem: &str) -> io::Result<PathBuf> {
        self.build(
            &format!("examples/{example}/guest/Cargo.toml"),
            &["--target", "wasm32-unknown-unknown"],
        )?;
        Ok(self
            .target
            .join("wasm32-unknown-unknown/release")
            .join(format!("{stem}.wasm")))
    }
}
