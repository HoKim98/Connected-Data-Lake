//! Build a standalone Rust example through the installed PolyASM toolchain.

use clap::{Parser, ValueEnum};
use std::{
    path::PathBuf,
    process::{Command, ExitCode},
};

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Example {
    Atomic,
    Checksum,
    Curve,
    Gradient,
    Palette,
    Pulse,
    Xdp,
}

impl Example {
    fn package(self) -> &'static str {
        match self {
            Self::Atomic => "polyasm-atomic-example",
            Self::Checksum => "polyasm-checksum-example",
            Self::Curve => "polyverse-curve-example",
            Self::Gradient => "polyverse-gradient-example",
            Self::Palette => "polyverse-palette-example",
            Self::Pulse => "polyverse-pulse-example",
            Self::Xdp => "polyasm-xdp-example",
        }
    }

    fn target(self) -> Target {
        match self {
            Self::Xdp => Target::Polyasm64,
            _ => Target::Polyasm32,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Target {
    #[value(name = "polyasm32-unknown-unknown")]
    Polyasm32,
    #[value(name = "polyasm64-unknown-unknown")]
    Polyasm64,
}

impl Target {
    fn triple(self) -> &'static str {
        match self {
            Self::Polyasm32 => "polyasm32-unknown-unknown",
            Self::Polyasm64 => "polyasm64-unknown-unknown",
        }
    }

    fn flags(self) -> &'static str {
        match self {
            Self::Polyasm32 => {
                "CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS"
            }
            Self::Polyasm64 => {
                "CARGO_TARGET_POLYASM64_UNKNOWN_UNKNOWN_RUSTFLAGS"
            }
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Backend {
    Cranelift,
    Llvm,
}

impl Backend {
    fn flag(self) -> &'static str {
        match self {
            Self::Cranelift => "-Zcodegen-backend=cranelift",
            Self::Llvm => "-Zcodegen-backend=llvm",
        }
    }
}

#[derive(Debug, Parser)]
struct Args {
    #[arg(value_enum)]
    example: Example,
    #[arg(long, default_value = "target/polyasm-examples")]
    output: PathBuf,
    #[arg(long, value_enum, default_value = "llvm")]
    backend: Backend,
    #[arg(long, default_value = "polyasm-stage1-llvm")]
    toolchain: String,
    #[arg(long, value_enum)]
    target: Option<Target>,
}

fn main() -> ExitCode {
    let args = Args::parse();
    match build(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            #[cfg(feature = "tracing")]
            tracing::error!(%error, "the example compiler failed");
            #[cfg(not(feature = "tracing"))]
            let _ = error;
            ExitCode::FAILURE
        }
    }
}

fn build(args: &Args) -> std::io::Result<()> {
    let mut command = Command::new("cargo");
    let flag = args.backend.flag();
    let target = args.target.unwrap_or_else(|| args.example.target());
    let flags_name = target.flags();
    let mut flags = std::env::var(flags_name).unwrap_or_default();
    flags.push(' ');
    flags.push_str(flag);
    command.env(flags_name, flags);
    if let Ok(mut flags) = std::env::var("CARGO_ENCODED_RUSTFLAGS") {
        if !flags.is_empty() {
            flags.push('\u{1f}');
        }
        flags.push_str(flag);
        command.env("CARGO_ENCODED_RUSTFLAGS", flags);
    } else if let Ok(mut flags) = std::env::var("RUSTFLAGS") {
        flags.push(' ');
        flags.push_str(flag);
        command.env("RUSTFLAGS", flags);
    }
    if std::env::var_os("POLYASM_LLVM_EMITTER").is_none() {
        let emitter =
            std::env::current_exe()?.with_file_name("polyasm-llvm-emit");
        if emitter.is_file() {
            command.env("POLYASM_LLVM_EMITTER", emitter);
        }
    }
    let status = command
        .arg(format!("+{}", args.toolchain))
        .args([
            "-Z",
            "unstable-options",
            "build",
            "--release",
            "--lib",
            "--package",
        ])
        .arg(args.example.package())
        .args(["--target", target.triple(), "--artifact-dir"])
        .arg(&args.output)
        .status()?;
    if !status.success() {
        return Err(std::io::Error::other("the compiler rejected the example"));
    }
    let file_name =
        format!("{}.poly", args.example.package().replace('-', "_"));
    let bytes = std::fs::read(args.output.join(file_name))?;
    polyasm_format::decode_container(&bytes).map_err(|error| {
        std::io::Error::other(format!("invalid PolyASM artifact: {error:?}"))
    })?;
    Ok(())
}
