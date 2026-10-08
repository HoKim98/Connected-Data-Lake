//! Build a standalone Rust example through the installed PolyASM toolchain.

use std::{
    io::Write,
    path::PathBuf,
    process::{Command, ExitCode},
};

use clap::{Parser, ValueEnum};

/// Standalone example the tool compiles.
#[derive(Copy, Clone, Debug, ValueEnum)]
enum Example {
    /// Atomic counter for an FPGA.
    Atomic,
    /// Byte checksum for Wasm.
    Checksum,
    /// Smooth curve shader.
    Curve,
    /// Horizontal gradient shader.
    Gradient,
    /// RGBA palette shader.
    Palette,
    /// Central pulse shader.
    Pulse,
    /// IPv4 packet filter for XDP.
    Xdp,
}

impl Example {
    /// Cargo package of the example guest.
    const fn package(self) -> &'static str {
        match self {
            Self::Atomic => "wasm-direct-example-polyasm-atomic-guest",
            Self::Checksum => "wasm-direct-example-polyasm-checksum-guest",
            Self::Curve => "wasm-direct-example-polyverse-curve-guest",
            Self::Gradient => "wasm-direct-example-polyverse-gradient-guest",
            Self::Palette => "wasm-direct-example-polyverse-palette-guest",
            Self::Pulse => "wasm-direct-example-polyverse-pulse-guest",
            Self::Xdp => "wasm-direct-example-polyasm-xdp-guest",
        }
    }

    /// PolyASM target the example compiles for by default.
    const fn target(self) -> Target {
        match self {
            Self::Xdp => Target::Polyasm64,
            _ => Target::Polyasm32,
        }
    }
}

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
    /// Target triple spelled for Cargo.
    const fn triple(self) -> &'static str {
        match self {
            Self::Polyasm32 => "polyasm32-unknown-unknown",
            Self::Polyasm64 => "polyasm64-unknown-unknown",
        }
    }

    /// Environment variable carrying the target's rustc flags.
    const fn flags(self) -> &'static str {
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

/// Code generator of the PolyASM toolchain.
#[derive(Copy, Clone, Debug, ValueEnum)]
enum Backend {
    /// Cranelift code generator.
    Cranelift,
    /// LLVM code generator.
    Llvm,
}

impl Backend {
    /// Rustc flag that selects the code generator.
    const fn flag(self) -> &'static str {
        match self {
            Self::Cranelift => "-Zcodegen-backend=cranelift",
            Self::Llvm => "-Zcodegen-backend=llvm",
        }
    }
}

/// Command-line arguments of the example compiler.
#[derive(Debug, Parser)]
struct Args {
    /// Example to compile; its absence runs the checksum natively.
    #[arg(value_enum)]
    example: Option<Example>,
    /// Directory receiving the `.poly` artifact.
    #[arg(
        long,
        env = "POLYASM_EXAMPLE_OUTPUT",
        default_value = "target/polyasm-examples"
    )]
    output: PathBuf,
    /// Cargo target directory of the guest build.
    #[arg(long, env = "POLYASM_EXAMPLE_BUILD_DIR")]
    build_dir: Option<PathBuf>,
    /// Code generator of the toolchain.
    #[arg(long, value_enum, default_value = "llvm")]
    backend: Backend,
    /// PolyASM toolchain that compiles the guest.
    #[arg(
        long,
        env = "POLYASM_EXAMPLE_TOOLCHAIN",
        default_value = "polyasm-stage1-llvm"
    )]
    toolchain: String,
    /// PolyASM target overriding the example's own.
    #[arg(long, value_enum)]
    target: Option<Target>,
}

/// Compiles the selected example and reports a failure through tracing.
fn main() -> ExitCode {
    let args = Args::parse();
    match build(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            ::wasm_direct_core::tracing::error!(
                %error,
                "the example compiler failed"
            );
            ExitCode::FAILURE
        }
    }
}

/// Compiles the example into a `.poly` artifact and decodes its container.
fn build(args: &Args) -> std::io::Result<()> {
    let Some(example) = args.example else {
        let checksum = wasm_direct_example_polyasm_checksum_guest::checksum(
            b"hello-world",
        );
        return writeln!(std::io::stdout(), "checksum: {checksum}");
    };
    let mut command = Command::new("cargo");
    // Custom compiler metadata keeps away from the host runner cache.
    command.env(
        "CARGO_TARGET_DIR",
        args.build_dir
            .clone()
            .unwrap_or_else(|| args.output.join("build")),
    );
    let flag = args.backend.flag();
    let target = args.target.unwrap_or_else(|| example.target());
    let flags_name = target.flags();
    let mut flags =
        wasm_direct_example_base::setting(flags_name).unwrap_or_default();
    flags.push(' ');
    flags.push_str(flag);
    command.env(flags_name, flags);
    if let Ok(mut flags) =
        wasm_direct_example_base::setting("CARGO_ENCODED_RUSTFLAGS")
    {
        if !flags.is_empty() {
            flags.push('\u{1f}');
        }
        flags.push_str(flag);
        command.env("CARGO_ENCODED_RUSTFLAGS", flags);
    } else if let Ok(mut flags) = wasm_direct_example_base::setting("RUSTFLAGS")
    {
        flags.push(' ');
        flags.push_str(flag);
        command.env("RUSTFLAGS", flags);
    }
    if wasm_direct_example_base::setting_os("POLYASM_LLVM_EMITTER").is_none() {
        let emitter = wasm_direct_example_base::current_executable()?
            .with_file_name("polyasm-llvm-emit");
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
        .arg(example.package())
        .args(["--target", target.triple(), "--artifact-dir"])
        .arg(&args.output)
        .status()?;
    if !status.success() {
        return Err(std::io::Error::other(
            "the toolchain stopped on the example",
        ));
    }
    let file_name = format!("{}.poly", example.package().replace('-', "_"));
    let bytes = std::fs::read(args.output.join(file_name))?;
    polyasm_format::decode_container(&bytes).map_err(|error| {
        std::io::Error::other(format!("invalid PolyASM artifact: {error:?}"))
    })?;
    Ok(())
}
