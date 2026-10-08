//! The guest library compiled into a PolyASM image by a PolyASM toolchain.

use std::{io::Write, path::PathBuf, process::Command};

use clap::{Args, ValueEnum};
use wasm_direct_core::{error::bail, result::Result};

use crate::consts::{
    DEFAULT_GUEST_BUILD, DEFAULT_GUEST_DIRECTORY, DEFAULT_TOOLCHAIN,
    GUEST_IMAGE, GUEST_PACKAGE,
};

/// PolyASM target triple.
#[derive(Copy, Clone, Debug, ValueEnum)]
enum Target {
    /// 32-bit PolyASM.
    #[value(name = "polyasm32-unknown-unknown")]
    Polyasm32,
    /// 64-bit PolyASM.
    #[value(name = "polyasm64-unknown-unknown")]
    Polyasm64,
}

impl Target {
    /// The triple spelled for Cargo.
    const fn triple(self) -> &'static str {
        match self {
            Self::Polyasm32 => "polyasm32-unknown-unknown",
            Self::Polyasm64 => "polyasm64-unknown-unknown",
        }
    }
}

/// Code generator of the PolyASM toolchain.
#[derive(Copy, Clone, Debug, ValueEnum)]
enum Backend {
    /// Cranelift code generator.
    Cranelift,
    /// LLVM code generator.
    Llvm,
}

impl Backend {
    /// The rustc flag selecting the code generator.
    const fn flag(self) -> &'static str {
        match self {
            Self::Cranelift => "-Zcodegen-backend=cranelift",
            Self::Llvm => "-Zcodegen-backend=llvm",
        }
    }
}

/// Options of the guest build.
#[derive(Clone, Debug, Args)]
pub struct Guest {
    /// Rust toolchain providing the PolyASM targets.
    #[arg(long, env = "POLYASM_TOOLCHAIN", default_value = DEFAULT_TOOLCHAIN)]
    toolchain: String,
    /// PolyASM target of the image.
    #[arg(long, value_enum, default_value = "polyasm64-unknown-unknown")]
    target: Target,
    /// Code generator of the toolchain.
    #[arg(long, value_enum, default_value = "llvm")]
    backend: Backend,
    /// Cargo target directory of the guest build.
    #[arg(long, default_value = DEFAULT_GUEST_BUILD)]
    build_dir: PathBuf,
    /// Directory receiving the image.
    #[arg(long, default_value = DEFAULT_GUEST_DIRECTORY)]
    artifact_dir: PathBuf,
}

impl Guest {
    /// Builds the image and writes its path.
    pub fn run(&self, output: &mut dyn Write) -> Result<()> {
        let triple = self.target.triple();
        let status = Command::new("cargo")
            .arg(format!("+{}", self.toolchain))
            .args(["-Z", "unstable-options", "build", "--release", "--lib"])
            .args(["--package", GUEST_PACKAGE, "--target", triple])
            .arg("--config")
            .arg(format!(
                "target.{triple}.rustflags=[\"{}\"]",
                self.backend.flag()
            ))
            .arg("--target-dir")
            .arg(&self.build_dir)
            .arg("--artifact-dir")
            .arg(&self.artifact_dir)
            .status()?;
        if !status.success() {
            bail!(
                Other,
                "the {} toolchain stopped on the guest",
                self.toolchain
            )
        }
        let image = self.artifact_dir.join(GUEST_IMAGE);
        ::wasm_direct_core::tracing::info!(
            image = %image.display(),
            "the guest image stands"
        );
        writeln!(output, "{{\"image\":\"{}\"}}", image.display())?;
        Ok(())
    }
}
