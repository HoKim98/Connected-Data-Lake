//! Compiles a Polytime GUI guest and serves it in a browser WebGPU canvas.

use std::{
    io,
    net::{SocketAddr, TcpListener},
    num::{NonZeroU32, NonZeroU64},
    path::{Path, PathBuf},
    process::Command,
};

use clap::Parser;
use wasm_direct_example_web::workspace::Workspace;

/// Command-line arguments of the browser GUI server.
#[derive(Parser)]
#[command(
    about = "Compile a Polytime GUI guest and serve it in a WebGPU canvas"
)]
struct Args {
    /// Guest the canvas draws.
    #[arg(
        default_value = "palette",
        value_parser = wasm_direct_example_web_polyverse_guest::NAMES
    )]
    example: String,
    /// Loopback address the server listens on.
    #[arg(
        long,
        env = "EXAMPLE_POLYVERSE_LISTEN",
        default_value = "127.0.0.1:8092"
    )]
    listen: SocketAddr,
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
    /// Canvas width in pixels.
    #[arg(long, env = "EXAMPLE_GUI_WIDTH", default_value = "960")]
    width: NonZeroU32,
    /// Canvas height in pixels.
    #[arg(long, env = "EXAMPLE_GUI_HEIGHT", default_value = "540")]
    height: NonZeroU32,
    /// Stop after a number of presented frames; otherwise keep drawing.
    #[arg(long, env = "EXAMPLE_GUI_FRAMES")]
    frames: Option<NonZeroU64>,
    /// Presents through the software fallback adapter.
    #[arg(long, env = "EXAMPLE_GUI_SOFTWARE")]
    software: bool,
    /// Cargo executable that builds the compiler and the presenter.
    #[arg(long, env = "CARGO", default_value = "cargo")]
    cargo: PathBuf,
    /// Cargo target directory; a relative path starts at the repository
    /// root.
    #[arg(long, env = "CARGO_TARGET_DIR", default_value = "target")]
    target_dir: PathBuf,
    /// Root of the generated example inputs; `examples` inside the target
    /// directory stands in when it is absent.
    #[arg(long, env = "EXAMPLE_DATA_ROOT")]
    data_root: Option<PathBuf>,
}

/// Compiles the guest `args.example` to PolyASM in `workspace` and answers
/// its WGSL fragment shader for the browser canvas.
fn shader(args: &Args, workspace: &Workspace) -> io::Result<String> {
    let name = &args.example;
    let repository = wasm_direct_example_base::repository();
    let output = workspace.work_dir(&format!("polyverse-{name}"))?;
    workspace.build(
        "examples/polyasm-examples/runner/Cargo.toml",
        &["--bin", "wasm-direct-example-polyasm-examples"],
    )?;
    let status =
        Command::new(workspace.release("wasm-direct-example-polyasm-examples"))
            .current_dir(&repository)
            .arg(name)
            .arg("--output")
            .arg(&output)
            .arg("--build-dir")
            .arg(
                workspace
                    .target
                    .join("gui-compiler")
                    .join(format!("{}-{}", args.toolchain, args.backend)),
            )
            .args(["--backend", &args.backend, "--toolchain", &args.toolchain])
            .status()?;
    if !status.success() {
        return Err(io::Error::other("GUI guest compilation failed"));
    }
    workspace.build(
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
    let path = workspace.work_dir("web-polyverse")?.join("guest.wgsl");
    let mut command = Command::new(workspace.release("wasm-direct"));
    command
        .current_dir(&repository)
        .arg("build")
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
    command.arg("--machine-output").arg(&path);
    if !command.status()?.success() {
        return Err(io::Error::other("browser shader compilation failed"));
    }
    std::fs::read_to_string(path)
}

/// Answers one browser request: the settings, the shader or a static asset.
fn serve(
    stream: &mut std::net::TcpStream,
    settings: &str,
    shader: &str,
) -> io::Result<()> {
    let request = wasm_direct_example_web::Request::read(stream)?;
    if !request.local(stream) {
        return wasm_direct_example_web::respond(
            stream,
            403,
            "text/plain",
            b"local origin required",
        );
    }
    if request.route == "/settings.json" {
        return wasm_direct_example_web::respond(
            stream,
            200,
            "application/json",
            settings.as_bytes(),
        );
    }
    if request.route == "/guest.wgsl" {
        return wasm_direct_example_web::respond(
            stream,
            200,
            "text/plain",
            shader.as_bytes(),
        );
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or_else(|| io::Error::other("example directory"))?;
    if !wasm_direct_example_web::asset(
        stream,
        &request,
        root,
        &["index.html", "client.mjs"],
    )? {
        wasm_direct_example_web::respond(
            stream,
            404,
            "text/plain",
            b"not found",
        )?;
    }
    Ok(())
}

/// Compiles the shader, reports the server URL and serves the canvas.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Print every event to the terminal
    ::wasm_direct_example_web::init();

    let args = Args::parse();
    let workspace = Workspace::new(
        args.cargo.clone(),
        &args.target_dir,
        args.data_root.clone(),
    );
    let shader = shader(&args, &workspace)?;
    let settings = wasm_direct_example_web::json::json!({
        "frames": args.frames.map(|n| n.get()),
        "height": args.height.get(),
        "software": args.software,
        "width": args.width.get(),
    })
    .to_string();
    let server = TcpListener::bind(args.listen)?;
    ::wasm_direct_core::tracing::info!(
        url = %format_args!("http://{}", server.local_addr()?),
        example = %args.example,
        "the canvas serves"
    );
    for stream in server.incoming() {
        if let Err(error) = serve(&mut stream?, &settings, &shader) {
            ::wasm_direct_core::tracing::warn!(%error, "request failed");
        }
    }
    Ok(())
}
