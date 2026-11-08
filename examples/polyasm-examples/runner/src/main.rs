//! The example compiler building each standalone Rust example through the
//! installed PolyASM toolchain and presenting a shader example in a native
//! Polyverse window through `wasm-direct`.

use std::{
    fs, io,
    num::{NonZeroU32, NonZeroU64},
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

use clap::{Parser, ValueEnum};

/// Standalone example the tool compiles.
#[derive(Copy, Clone, Debug, ValueEnum)]
enum Example {
    /// Atomic counter.
    Atomic,
    /// Byte checksum.
    Checksum,
    /// Smooth curve shader.
    Curve,
    /// Horizontal gradient shader.
    Gradient,
    /// RGBA palette shader.
    Palette,
    /// Central pulse shader.
    Pulse,
    /// IPv4 packet filter.
    Xdp,
}

impl Example {
    /// Name of the example in the window title.
    const fn name(self) -> &'static str {
        match self {
            Self::Atomic => "atomic",
            Self::Checksum => "checksum",
            Self::Curve => "curve",
            Self::Gradient => "gradient",
            Self::Palette => "palette",
            Self::Pulse => "pulse",
            Self::Xdp => "xdp",
        }
    }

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
    /// Example to compile; without one, the checksum example sums the bytes
    /// of `hello-world` on the host.
    #[arg(value_enum)]
    example: Option<Example>,
    /// Directory receiving the `.poly` artifact, relative to the repository
    /// root.
    #[arg(
        long,
        env = "POLYASM_EXAMPLE_OUTPUT",
        default_value = "target/polyasm-examples"
    )]
    output: PathBuf,
    /// Cargo target directory of the guest build; `<output>/build` serves by
    /// default.
    #[arg(long, env = "POLYASM_EXAMPLE_BUILD_DIR")]
    build_dir: Option<PathBuf>,
    /// Code generator of the toolchain.
    #[arg(
        long,
        value_enum,
        env = "POLYASM_EXAMPLE_BACKEND",
        default_value = "llvm"
    )]
    backend: Backend,
    /// PolyASM toolchain that compiles the guest.
    #[arg(
        long,
        env = "POLYASM_EXAMPLE_TOOLCHAIN",
        default_value = "polyasm-stage1-llvm"
    )]
    toolchain: String,
    /// PolyASM target in place of the example's own.
    #[arg(long, value_enum)]
    target: Option<Target>,
    /// Presents the compiled shader in a native Polyverse window.
    #[arg(long)]
    window: bool,
    /// Window width in pixels.
    #[arg(long, env = "EXAMPLE_GUI_WIDTH", default_value = "960")]
    width: NonZeroU32,
    /// Window height in pixels.
    #[arg(long, env = "EXAMPLE_GUI_HEIGHT", default_value = "540")]
    height: NonZeroU32,
    /// Closes the window after this many presented frames; the window stays
    /// open until it closes by hand when absent.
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
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

/// Compiles the selected example and reports a failure through tracing.
fn main() -> ExitCode {
    let args = Args::parse();

    // Print every event to the terminal
    ::wasm_direct_core::edma::EDMABuilder::observe(
        args.runtime.edma.openark.clone(),
    );

    match build(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            ::wasm_direct_core::tracing::error!(
                %error,
                "the example compiler stopped"
            );
            ExitCode::FAILURE
        }
    }
}

/// Compiles the example into a `.poly` artifact and presents it when the
/// window is on.
fn build(args: &Args) -> io::Result<()> {
    let Some(example) = args.example else {
        let checksum = wasm_direct_example_polyasm_checksum_guest::checksum(
            b"hello-world",
        );
        ::wasm_direct_core::tracing::info!(checksum, "the bytes sum up");
        return Ok(());
    };
    let repository = wasm_direct_example_base::repository();
    let output = repository.join(&args.output);
    let build_dir = args
        .build_dir
        .as_ref()
        .map_or_else(|| output.join("build"), |dir| repository.join(dir));
    let target = args.target.unwrap_or_else(|| example.target());
    let flags = format!(
        "target.{}.rustflags=[\"{}\"]",
        target.triple(),
        args.backend.flag(),
    );
    // The `+toolchain` argument reaches the rustup proxy named `cargo`.
    let status = Command::new("cargo")
        .current_dir(&repository)
        .arg(format!("+{}", args.toolchain))
        .args(["-Zbuild-std=core,alloc", "--config", &flags])
        .args(["rustc", "--release", "--lib", "--crate-type", "cdylib"])
        .arg("--package")
        .arg(example.package())
        .args(["--target", target.triple(), "--target-dir"])
        .arg(&build_dir)
        .status()?;
    if !status.success() {
        return Err(io::Error::other("the toolchain stopped on the example"));
    }
    let file_name = format!("{}.poly", example.package().replace('-', "_"));
    let artifact = output.join(&file_name);
    let built = build_dir.join(target.triple()).join("release");
    fs::create_dir_all(&output)?;
    fs::copy(built.join(file_name), &artifact)?;
    ::wasm_direct_core::tracing::info!(
        artifact = %artifact.display(),
        "the example compiled"
    );
    if args.window {
        present(args, example, &repository, &artifact)?;
    }
    Ok(())
}

/// Presents the shader artifact through `wasm-direct` in a native window.
fn present(
    args: &Args,
    example: Example,
    repository: &Path,
    artifact: &Path,
) -> io::Result<()> {
    let mut command = Command::new(&args.cargo);
    command
        .current_dir(repository)
        .args(["run", "--release", "--manifest-path"])
        .arg(repository.join("crates/wasm-direct/Cargo.toml"))
        .arg("--target-dir")
        .arg(repository.join(&args.target_dir))
        .args(["--no-default-features", "--features", "polyverse"])
        .args(["--", "run"])
        .arg(artifact)
        .args([
            "--gui",
            "--gui-title",
            &format!("Polytime · {}", example.name()),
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
        return Err(io::Error::other("the window host stopped"));
    }
    Ok(())
}
