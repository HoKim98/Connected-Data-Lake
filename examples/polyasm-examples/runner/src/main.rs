//! The example compiler building each standalone Rust example through the
//! installed PolyASM toolchain and presenting a shader example in a native
//! Polyverse window.

use std::{
    io,
    num::{NonZeroU32, NonZeroU64},
    path::{Path, PathBuf},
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

    /// Cargo variable carrying the target's rustc flags.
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
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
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
    /// Rustc flags of 32-bit PolyASM guests, extended by the backend flag.
    #[arg(long, env = "CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS")]
    polyasm32_rustflags: Option<String>,
    /// Rustc flags of 64-bit PolyASM guests, extended by the backend flag.
    #[arg(long, env = "CARGO_TARGET_POLYASM64_UNKNOWN_UNKNOWN_RUSTFLAGS")]
    polyasm64_rustflags: Option<String>,
    /// Encoded rustc flags of the guest build, extended by the backend flag.
    #[arg(long, env = "CARGO_ENCODED_RUSTFLAGS")]
    encoded_rustflags: Option<String>,
    /// Rustc flags of the guest build, extended by the backend flag when
    /// encoded flags are absent.
    #[arg(long, env = "RUSTFLAGS")]
    rustflags: Option<String>,
    /// LLVM emitter of the toolchain; `polyasm-llvm-emit` beside this
    /// program serves by default.
    #[arg(long, env = "POLYASM_LLVM_EMITTER")]
    llvm_emitter: Option<PathBuf>,
    /// Presents the compiled shader in a native Polyverse window.
    #[arg(long)]
    window: bool,
    /// Window width in pixels.
    #[arg(long, env = "EXAMPLE_GUI_WIDTH", default_value = "960")]
    width: NonZeroU32,
    /// Window height in pixels.
    #[arg(long, env = "EXAMPLE_GUI_HEIGHT", default_value = "540")]
    height: NonZeroU32,
    /// Close after a number of presented frames; otherwise stay open.
    #[arg(long, env = "EXAMPLE_GUI_FRAMES")]
    frames: Option<NonZeroU64>,
    /// Presents through the software fallback adapter.
    #[arg(long, env = "EXAMPLE_GUI_SOFTWARE")]
    software: bool,
    /// Cargo program that builds the `wasm-direct` window host.
    #[arg(long, env = "CARGO", default_value = "cargo")]
    cargo: PathBuf,
    /// Cargo target directory of the `wasm-direct` window host, relative to
    /// the repository root.
    #[arg(long, env = "CARGO_TARGET_DIR", default_value = "target")]
    target_dir: PathBuf,
    /// Log level and export of every event the compiler records.
    #[cfg(feature = "tracing")]
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

/// Compiles the selected example and reports a failure through tracing.
fn main() -> ExitCode {
    let args = Args::parse();

    // Print every event to the terminal
    #[cfg(feature = "tracing")]
    ::wasm_direct_core::edma::EDMABuilder::observe(
        args.runtime.edma.openark.clone(),
    );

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

/// Compiles the example into a `.poly` artifact, decodes its container and
/// presents it when the window is on.
fn build(args: &Args) -> io::Result<()> {
    let Some(example) = args.example else {
        let checksum = wasm_direct_example_polyasm_checksum_guest::checksum(
            b"hello-world",
        );
        ::wasm_direct_core::tracing::info!(checksum, "the bytes sum up");
        return Ok(());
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
    let mut flags = match target {
        Target::Polyasm32 => args.polyasm32_rustflags.clone(),
        Target::Polyasm64 => args.polyasm64_rustflags.clone(),
    }
    .unwrap_or_default();
    flags.push(' ');
    flags.push_str(flag);
    command.env(target.flags(), flags);
    if let Some(mut flags) = args.encoded_rustflags.clone() {
        if !flags.is_empty() {
            flags.push('\u{1f}');
        }
        flags.push_str(flag);
        command.env("CARGO_ENCODED_RUSTFLAGS", flags);
    } else if let Some(mut flags) = args.rustflags.clone() {
        flags.push(' ');
        flags.push_str(flag);
        command.env("RUSTFLAGS", flags);
    }
    if let Some(emitter) = &args.llvm_emitter {
        command.env("POLYASM_LLVM_EMITTER", emitter);
    } else {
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
        return Err(io::Error::other("the toolchain stopped on the example"));
    }
    let file_name = format!("{}.poly", example.package().replace('-', "_"));
    let artifact = args.output.join(file_name);
    let bytes = std::fs::read(&artifact)?;
    polyasm_format::decode_container(&bytes).map_err(|error| {
        io::Error::other(format!("invalid PolyASM artifact: {error:?}"))
    })?;
    if args.window {
        present(args, example, &artifact, &bytes)?;
    }
    Ok(())
}

/// Links the shader artifact for its entry record and presents it through
/// `wasm-direct` in a native window.
fn present(
    args: &Args,
    example: Example,
    artifact: &Path,
    bytes: &[u8],
) -> io::Result<()> {
    let opened = polytime_core::portable::container::decode(bytes)
        .map_err(|e| io::Error::other(format!("invalid GUI artifact: {e}")))?;
    let linked = polytime_core::portable::link::link(
        polytime_core::portable::link::Linkable {
            sections: &opened.sections,
            header: opened.header,
            heap_end: polytime_core::geometry::stack_base(),
        },
    )
    .map_err(|e| io::Error::other(format!("GUI link failed: {e}")))?;
    let mut entries = linked
        .functions
        .iter()
        .filter(|f| f.name.contains("polyasm_entry"));
    let entry = entries
        .next()
        .ok_or_else(|| io::Error::other("GUI guest entry is missing"))?
        .record;
    if entries.next().is_some() {
        return Err(io::Error::other("GUI guest entry is ambiguous"));
    }
    let name = example
        .to_possible_value()
        .ok_or_else(|| io::Error::other("the example carries a name"))?;
    let repository = wasm_direct_example_base::repository();
    let mut command = Command::new(&args.cargo);
    command
        .current_dir(&repository)
        .args(["run", "--release", "--manifest-path"])
        .arg(repository.join("crates/wasm-direct/Cargo.toml"))
        .arg("--target-dir")
        .arg(repository.join(&args.target_dir))
        .args(["--no-default-features", "--features", "polyverse"])
        .args(["--", "run"])
        .arg(std::path::absolute(artifact)?)
        .args(["--machine-record", &entry.to_string()])
        .args([
            "--gui",
            "--gui-title",
            &format!("Polytime · {}", name.get_name()),
            "--gui-width",
            &args.width.to_string(),
            "--gui-height",
            &args.height.to_string(),
        ]);
    if matches!(example, Example::Palette) {
        command.args(["--gui-color", "rgba"]);
        if args.backend == Backend::Llvm {
            command.args([
                "--gui-horizontal-register",
                "r1",
                "--gui-vertical-register",
                "r2",
            ]);
        }
    }
    if let Some(frames) = args.frames {
        command.args(["--gui-frames", &frames.to_string()]);
    }
    if args.software {
        command.arg("--gui-fallback-adapter");
    }
    if !command.status()?.success() {
        return Err(io::Error::other("GUI presentation failed"));
    }
    Ok(())
}
