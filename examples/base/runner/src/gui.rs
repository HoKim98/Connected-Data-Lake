//! Compile the example guest and present it in a native Polyverse window.

use std::{
    io,
    num::{NonZeroU32, NonZeroU64},
    process::Command,
};

use clap::Parser;

/// Command-line arguments of a Polyverse window runner.
#[derive(Parser)]
#[command(about = "Build the PolyASM guest and open its Polytime GUI")]
pub struct Gui {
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
    pub width: NonZeroU32,
    /// Window height in pixels.
    #[arg(long, env = "EXAMPLE_GUI_HEIGHT", default_value = "540")]
    pub height: NonZeroU32,
    /// Close after a number of presented frames; otherwise stay open.
    #[arg(long, env = "EXAMPLE_GUI_FRAMES")]
    pub frames: Option<NonZeroU64>,
    /// Presents through the software fallback adapter.
    #[arg(long, env = "EXAMPLE_GUI_SOFTWARE")]
    pub software: bool,
}

/// Compiles the guest named `name` and prepares the `wasm-direct` command
/// that runs `action` on it.
fn command(name: &str, args: &Gui, action: &str) -> io::Result<Command> {
    let output = crate::work_dir(&format!("polyverse-{name}"))?;
    crate::build(
        "examples/polyasm-examples/runner/Cargo.toml",
        &["--bin", "wasm-direct-example-polyasm-examples"],
    )?;
    let status = Command::new(
        crate::target().join("release/wasm-direct-example-polyasm-examples"),
    )
    .current_dir(crate::repository())
    .arg(name)
    .arg("--output")
    .arg(&output)
    .arg("--build-dir")
    .arg(
        crate::target()
            .join("gui-compiler")
            .join(format!("{}-{}", args.toolchain, args.backend)),
    )
    .args(["--backend", &args.backend, "--toolchain", &args.toolchain])
    .status()?;
    if !status.success() {
        return Err(io::Error::other("GUI guest compilation failed"));
    }
    crate::build(
        "crates/wasm-direct/Cargo.toml",
        &["--no-default-features", "--features", "polyverse"],
    )?;
    let artifact =
        output.join(format!("wasm_direct_example_polyverse_{name}_guest.poly"));
    let bytes = std::fs::read(&artifact)?;
    let opened = polytime_core::portable::container::decode(&bytes)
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
    let mut command = Command::new(crate::target().join("release/wasm-direct"));
    command
        .current_dir(crate::repository())
        .arg(action)
        .arg(&artifact)
        .args(["--machine-record", &entry.to_string()])
        .args([
            "--gui",
            "--gui-title",
            &format!("Polytime · {name}"),
            "--gui-width",
            &args.width.to_string(),
            "--gui-height",
            &args.height.to_string(),
        ]);
    if name == "palette" {
        command.args(["--gui-color", "rgba"]);
        if args.backend == "llvm" {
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
    Ok(command)
}

/// Compiles the guest named `name` and presents it in a native window.
pub fn run(name: &str) -> io::Result<()> {
    let mut command = command(name, &Gui::parse(), "run")?;
    if !command.status()?.success() {
        return Err(io::Error::other("GUI presentation failed"));
    }
    Ok(())
}

/// Compile the same guest fragment for browser WebGPU presentation.
pub fn shader(name: &str, args: &Gui) -> io::Result<String> {
    let path = crate::work_dir("web-polyverse")?.join("guest.wgsl");
    let mut command = command(name, args, "build")?;
    command.arg("--machine-output").arg(&path);
    if !command.status()?.success() {
        return Err(io::Error::other("browser shader compilation failed"));
    }
    std::fs::read_to_string(path)
}
