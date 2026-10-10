//! polydoom-viewer: native host for the polydoom guest.
//!
//! The guest (a polyasm32 `.poly` work run by wasm-direct) sends 8-bit DOOM
//! frames over the link socket the viewer listens on; the viewer uploads them
//! to the GPU, where a WGSL fragment shader expands palette indices to color.
//! Keyboard events travel back in the viewer's answers.
//!
//! Presentation paths: a wgpu surface in a winit window (local displays) and
//! an offscreen headless pass. Forwarded `ssh -Y` displays belong to the
//! guest's own X11 client: `play.sh` runs `wasm-direct run` alone, and the
//! viewer starts the guest with `-polydoom-link`.

#![feature(const_trait_impl)]

mod consts;
mod frame;
mod gpu;
mod headless;
mod keys;
mod run;
mod window;

use std::{
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::{Args, Parser, Subcommand, ValueEnum};
use polydoom_pure::png;
use wasm_direct_core::{
    RuntimeBuilder,
    primitive::Primitive,
    tracing::{error, info},
};
use wasm_direct_fs::store::Store;

/// The command line.
#[derive(Parser)]
#[command(
    name = "polydoom-viewer",
    version,
    about = "GPU viewer and input host for the polydoom guest"
)]
struct Cli {
    /// The X display the window opens on.
    #[arg(long, env = "DISPLAY", default_value = "", global = true)]
    display: String,
    /// The Wayland display the window opens on.
    #[arg(long, env = "WAYLAND_DISPLAY", default_value = "", global = true)]
    wayland_display: String,
    /// Log level and export of every event the viewer records, its
    /// result lines among them.
    #[command(flatten)]
    runtime: RuntimeBuilder,
    #[command(subcommand)]
    command: Command,
}

/// The subcommands.
#[derive(Subcommand)]
enum Command {
    /// Spawn the guest under wasm-direct and present its frames.
    Play(Play),
    /// Convert one frame image to PNG on the CPU.
    Snap {
        /// The wasm-direct-fs store FRAME names a file of; FRAME names a
        /// host file otherwise.
        #[arg(long)]
        store: Option<PathBuf>,
        /// A 65032-byte frame image.
        frame: String,
        /// Output PNG path.
        out: PathBuf,
    },
}

/// Window presentation path.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum Present {
    /// surface; host/TCP displays (ssh -Y gives localhost:10.0) point to
    /// play.sh.
    Auto,
    /// winit window with a wgpu (Vulkan) surface.
    Surface,
}

/// The options of `play`.
#[derive(Args)]
pub struct Play {
    /// The wasm-direct runtime binary (the default guest runner).
    #[arg(long)]
    pub wasm_direct: Option<PathBuf>,
    /// The polydoom guest (.poly) for wasm-direct.
    #[arg(long)]
    pub poly: Option<PathBuf>,
    /// The IWAD; the run directory links it under its own file name.
    #[arg(long)]
    pub iwad: Option<PathBuf>,
    /// Extra DOOM arguments, appended after "-iwad <name>".
    #[arg(long, default_value = "", allow_hyphen_values = true)]
    pub args: String,
    /// Run directory (default /dev/shm/polydoom-<pid>, removed on exit).
    #[arg(long)]
    pub run_dir: Option<PathBuf>,
    /// The wasm-direct-fs store of the guest's files: WADs, savegames,
    /// demos (default the run directory).
    #[arg(long)]
    pub store: Option<PathBuf>,
    /// Integer scale of the 320x200 frame.
    #[arg(long, default_value_t = 3)]
    pub scale: u32,
    /// Present with 4:3 aspect correction (320x240 per scale step).
    #[arg(long)]
    pub aspect: bool,
    /// Request the fallback (CPU) adapter.
    #[arg(long)]
    pub fallback_adapter: bool,
    /// Render into an offscreen texture (headless GPU path).
    #[arg(long)]
    pub headless: bool,
    /// Stop once the guest's frame seq reaches N (0 runs until the guest
    /// exits).
    #[arg(long, default_value_t = 0)]
    pub frames: u64,
    /// Directory for PNG screenshots of GPU output.
    #[arg(long)]
    pub shot_dir: Option<PathBuf>,
    /// Shot period in rendered frames (the first and last frames always get
    /// shots).
    #[arg(long, default_value_t = 0)]
    pub shot_every: u64,
    /// Scheduled key events: "TIC:KEY:down|up,..." by observed gametic.
    #[arg(long, default_value = "")]
    pub inject: String,
    /// Window presentation path.
    #[arg(long, value_enum, default_value_t = Present::Auto)]
    pub present: Present,
}

impl Play {
    /// The target size in pixels: the frame (or its 4:3 picture) times the
    /// scale.
    pub fn target_size(&self) -> (u32, u32) {
        let scale = self.scale.max(1);
        let height = if self.aspect {
            frame::ASPECT_HEIGHT
        } else {
            frame::HEIGHT
        };
        (frame::WIDTH * scale, height * scale)
    }

    /// The picture's width over its height.
    pub fn aspect_ratio(&self) -> f32 {
        let height = if self.aspect {
            frame::ASPECT_HEIGHT
        } else {
            frame::HEIGHT
        };
        frame::WIDTH.to_f32_rounded() / height.to_f32_rounded()
    }
}

/// Converts one frame image, the store file `input` of `store` or the host
/// file `input`, to a PNG on the CPU and records the result line.
fn snap(store: Option<&Path>, input: &str, out: &Path) -> Result<(), String> {
    let bytes = match store {
        Some(root) => root
            .to_str()
            .ok_or_else(|| format!("store {} is UTF-8", root.display()))
            .and_then(|root| {
                Store::open(root)
                    .read(input)
                    .map_err(|error| error.to_string())
            }),
        None => std::fs::read(input).map_err(|error| error.to_string()),
    }
    .map_err(|error| format!("{input}: {error}"))?;
    let length = bytes.len();
    let frame = frame::Frame::from_bytes(bytes).ok_or_else(|| {
        format!(
            "{input}: {length} bytes; a frame image spans {}",
            frame::FRAME_BYTES
        )
    })?;
    let image = png::encode_rgb(frame::WIDTH, frame::HEIGHT, &frame.rgb());
    std::fs::write(out, image)
        .map_err(|error| format!("{}: {error}", out.display()))?;
    info!(
        "polydoom-viewer snap: seq={} gametic={} -> {} ({}x{})",
        frame.seq(),
        frame.gametic(),
        out.display(),
        frame::WIDTH,
        frame::HEIGHT
    );
    Ok(())
}

/// True when DISPLAY names a host or TCP display ("localhost:10.0",
/// "10.0.0.5:0", "tcp/host:0"): the X server sits across a network link.
pub fn display_is_remote(display: &str) -> bool {
    let Some((host, _)) = display.rsplit_once(':') else {
        return false;
    };
    let host = host.strip_prefix("tcp/").unwrap_or(host);
    !(host.is_empty() || host == "unix" || host.starts_with('/'))
}

/// The hint for forwarded displays: the guest draws through its own X11
/// client.
fn guest_x11_hint() -> String {
    "the X11 window for ssh -Y displays comes from the guest itself: run \
     contrib/polydoom/play.sh (wasm-direct run with its own X11 client, \
     RENDER scaling and keysym input)"
        .into()
}

/// Runs the windowed presentation path `play` names on the X `display` or
/// the Wayland display `wayland`.
fn windowed(play: &Play, display: &str, wayland: &str) -> Result<(), String> {
    let wayland = !wayland.is_empty();
    match play.present {
        Present::Auto if display_is_remote(display) => {
            info!("polydoom-viewer: DISPLAY {display} crosses a network link");
            Err(guest_x11_hint())
        }
        Present::Auto if display.is_empty() && !wayland => Err(
            "DISPLAY is empty: log in with ssh -Y -C (X11 forwarding) or \
             start an X server"
                .into(),
        ),
        Present::Surface => {
            window::run(play).map_err(window::Failure::into_text)
        }
        Present::Auto => match window::run(play) {
            Err(window::Failure::Surface(error)) if !display.is_empty() => Err(
                format!("surface path failed ({error}); {}", guest_x11_hint()),
            ),
            other => other.map_err(window::Failure::into_text),
        },
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    ::wasm_direct_core::edma::EDMABuilder::observe(cli.runtime.edma.openark);
    let result = match &cli.command {
        Command::Play(play) if play.headless => headless::run(play),
        Command::Play(play) => {
            windowed(play, &cli.display, &cli.wayland_display)
        }
        Command::Snap { store, frame, out } => {
            snap(store.as_deref(), frame, out)
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(text) => {
            error!("polydoom-viewer: {text}");
            ExitCode::FAILURE
        }
    }
}
