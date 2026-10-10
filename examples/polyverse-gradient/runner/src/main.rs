//! Opens the Polyverse window that draws the gradient shader.

use std::{
    num::{NonZeroU32, NonZeroU64},
    path::PathBuf,
    process::{Command, ExitCode},
};

use clap::Parser;

/// Command-line arguments of the gradient window runner.
#[derive(Parser)]
#[command(about = "Build the gradient PolyASM guest and open its Polytime GUI")]
struct Args {
    /// PolyASM toolchain that compiles the guest.
    #[arg(
        long,
        env = "POLYASM_EXAMPLE_TOOLCHAIN",
        default_value = "polyasm-stage1-llvm"
    )]
    toolchain: String,
    /// Code generator of the toolchain.
    #[arg(
        long,
        env = "POLYASM_EXAMPLE_BACKEND",
        default_value = "llvm",
        value_parser = ["llvm", "cranelift"]
    )]
    backend: String,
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
    /// Directory holding the compiled guest, relative to the repository root;
    /// the target directory's `examples` serves by default.
    #[arg(long, env = "EXAMPLE_DATA_ROOT")]
    data_root: Option<PathBuf>,
    /// Cargo program that builds the compiler and the window host.
    #[arg(long, env = "CARGO", default_value = "cargo")]
    cargo: PathBuf,
    /// Cargo target directory, relative to the repository root.
    #[arg(long, env = "CARGO_TARGET_DIR", default_value = "target")]
    target_dir: PathBuf,
    /// Log level and export of every event the runner records.
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

/// Compiles the gradient guest through the example compiler and runs the
/// shader in the Polyverse window until it closes.
fn main() -> ExitCode {
    let args = Args::parse();

    // Print every event to the terminal
    ::wasm_direct_core::edma::EDMABuilder::observe(args.runtime.edma.openark);

    let repository = wasm_direct_example_base::repository();
    let target = repository.join(&args.target_dir);
    let output = args
        .data_root
        .as_ref()
        .map_or_else(|| target.join("examples"), |root| repository.join(root))
        .join("polyverse-gradient");
    let mut command = Command::new(&args.cargo);
    command
        .current_dir(&repository)
        .args(["run", "--release", "--manifest-path"])
        .arg(repository.join("examples/polyasm-examples/runner/Cargo.toml"))
        .arg("--target-dir")
        .arg(&target)
        .args(["--", "gradient", "--window", "--output"])
        .arg(&output)
        .arg("--build-dir")
        .arg(
            target
                .join("gui-compiler")
                .join(format!("{}-{}", args.toolchain, args.backend)),
        )
        .args(["--backend", &args.backend, "--toolchain", &args.toolchain])
        .args(["--width", &args.width.to_string()])
        .args(["--height", &args.height.to_string()])
        .arg("--cargo")
        .arg(&args.cargo)
        .arg("--target-dir")
        .arg(&target);
    if let Some(frames) = args.frames {
        command.args(["--frames", &frames.to_string()]);
    }
    if args.software {
        command.arg("--software");
    }
    match command.status() {
        Ok(status) if status.success() => ExitCode::SUCCESS,
        Ok(status) => {
            ::wasm_direct_core::tracing::error!(
                %status,
                "the example compiler stopped"
            );
            ExitCode::FAILURE
        }
        Err(error) => {
            ::wasm_direct_core::tracing::error!(
                %error,
                "the example compiler launch stopped"
            );
            ExitCode::FAILURE
        }
    }
}
