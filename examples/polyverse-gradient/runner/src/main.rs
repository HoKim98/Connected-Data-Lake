//! Opens the Polyverse window that draws the gradient shader.

use std::{
    io,
    num::{NonZeroU32, NonZeroU64},
    path::PathBuf,
    process::Command,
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
    #[arg(long, env = "POLYASM_EXAMPLE_BACKEND", default_value = "llvm", value_parser = ["llvm", "cranelift"])]
    backend: String,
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
    /// Directory holding the compiled guest; the target directory's
    /// `examples` serves by default.
    #[arg(long, env = "EXAMPLE_DATA_ROOT")]
    data_root: Option<PathBuf>,
    /// Cargo program that builds the compiler and the window host.
    #[arg(long, env = "CARGO", default_value = "cargo")]
    cargo: PathBuf,
    /// Cargo target directory, relative to the repository root.
    #[arg(long, env = "CARGO_TARGET_DIR", default_value = "target")]
    target_dir: PathBuf,
}

/// Compiles the gradient guest through the example compiler and runs the
/// shader in the Polyverse window until it closes.
fn main() -> io::Result<()> {
    let args = Args::parse();
    let repository = wasm_direct_example_base::repository();
    let target = repository.join(&args.target_dir);
    let output = args
        .data_root
        .as_ref()
        .map_or_else(|| target.join("examples"), |root| repository.join(root))
        .join(format!("polyverse-gradient-{}", std::process::id()));
    let mut command = Command::new(&args.cargo);
    command
        .current_dir(&repository)
        .args(["run", "--release", "--manifest-path"])
        .arg(repository.join("examples/polyasm-examples/runner/Cargo.toml"))
        .arg("--target-dir")
        .arg(&target)
        .args(["--bin", "wasm-direct-example-polyasm-examples", "--"])
        .args(["gradient", "--window", "--output"])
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
    if !command.status()?.success() {
        return Err(io::Error::other("GUI presentation failed"));
    }
    Ok(())
}
