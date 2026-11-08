//! The guest library built into the artifact `wasm-direct bench` opens:
//! a PolyASM container for a PolyASM target, a shared object for the host.

use std::{
    fs,
    path::{self, Path, PathBuf},
    process::Command,
};

use clap::ValueEnum;
use wasm_direct_core::{error::bail, result::Result};

use crate::consts::{
    GUEST_PACKAGE, GUEST_STEM, HOST_FEATURES, POLYASM_FEATURES, PROFILE,
};

/// Target of the guest build.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum Target {
    /// 64-bit PolyASM.
    #[value(name = "polyasm64-unknown-unknown")]
    Polyasm64,
    /// 32-bit PolyASM.
    #[value(name = "polyasm32-unknown-unknown")]
    Polyasm32,
    /// The host, as a native library.
    Host,
}

impl Target {
    /// Answers the PolyASM triple of this target, for a PolyASM target.
    const fn triple(self) -> Option<&'static str> {
        match self {
            Self::Polyasm64 => Some("polyasm64-unknown-unknown"),
            Self::Polyasm32 => Some("polyasm32-unknown-unknown"),
            Self::Host => None,
        }
    }

    /// Answers the guest features of this target.
    const fn features(self) -> &'static str {
        match self {
            Self::Polyasm64 | Self::Polyasm32 => POLYASM_FEATURES,
            Self::Host => HOST_FEATURES,
        }
    }

    /// Answers the artifact file of this target.
    fn file(self) -> String {
        match self {
            Self::Polyasm64 | Self::Polyasm32 => format!("{GUEST_STEM}.poly"),
            Self::Host => format!("lib{GUEST_STEM}.so"),
        }
    }
}

/// Code generator of the PolyASM toolchain.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum Backend {
    /// The LLVM code generator.
    Llvm,
    /// The Cranelift code generator.
    Cranelift,
}

impl Backend {
    /// Answers the name `-Zcodegen-backend` takes.
    const fn name(self) -> &'static str {
        match self {
            Self::Llvm => "llvm",
            Self::Cranelift => "cranelift",
        }
    }
}

/// One guest build.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Build<'a> {
    /// Cargo program of the build; a toolchain proxy, so `+TOOLCHAIN` picks
    /// the PolyASM one.
    pub(crate) cargo: &'a Path,
    /// Rust toolchain that builds the guest for a PolyASM target.
    pub(crate) toolchain: &'a str,
    /// Target of the build.
    pub(crate) target: Target,
    /// Code generator of a PolyASM build.
    pub(crate) backend: Backend,
    /// Cargo target directory of the build.
    pub(crate) build_dir: &'a Path,
    /// Directory receiving the artifact.
    pub(crate) artifact_dir: &'a Path,
}

impl Build<'_> {
    /// Builds the guest and answers the absolute path of its artifact.
    pub(crate) fn run(&self) -> Result<PathBuf> {
        let mut command = Command::new(self.cargo);
        if self.target.triple().is_some() {
            command.arg(format!("+{}", self.toolchain));
        }
        command
            .args(["rustc", "--lib", "--crate-type", "cdylib", "--package"])
            .arg(GUEST_PACKAGE)
            .args(["--profile", PROFILE, "--features", self.target.features()])
            .arg("--target-dir")
            .arg(self.build_dir);
        let mut built = self.build_dir.to_path_buf();
        if let Some(triple) = self.target.triple() {
            built.push(triple);
            command
                .args(["--target", triple, "-Zbuild-std=core,alloc"])
                .arg("--config")
                .arg(format!(
                    "target.{triple}.rustflags=[\"-Zcodegen-backend={}\"]",
                    self.backend.name()
                ));
        }
        ::wasm_direct_core::tracing::info!(?command, "building the guest");
        let status = command.status()?;
        if !status.success() {
            bail!(Other, "the guest build ends with {status}")
        }
        let artifact = self.artifact_dir.join(self.target.file());
        fs::create_dir_all(self.artifact_dir)?;
        fs::copy(built.join(PROFILE).join(self.target.file()), &artifact)?;
        Ok(path::absolute(artifact)?)
    }
}
