//! polydoom-viewer: native host for the polydoom guest.
//!
//! The guest (a polyasm32 `.poly` work run by wasm-direct) writes 8-bit DOOM
//! frames into `RUN/frame`; the viewer uploads them to the GPU, where a WGSL
//! fragment shader expands palette indices to color. Keyboard events travel
//! back through the `RUN/input` ring.
//!
//! Presentation paths: a wgpu surface in a winit window (local displays) and
//! an offscreen headless pass. Forwarded `ssh -Y` displays belong to the
//! guest's own X11 client: `play.sh` runs `wasm-direct run` alone, and the
//! viewer starts the guest with `-polydoom-files`.

mod frame;
mod gpu;
mod headless;
mod keys;
mod run;
mod window;

use std::{path::PathBuf, process::ExitCode};

use clap::{Args, Parser, Subcommand, ValueEnum};
use polydoom_pure::png;

#[derive(Parser)]
#[command(
    name = "polydoom-viewer",
    version,
    about = "GPU viewer and input host for the polydoom guest"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Spawn the guest under wasm-direct (or a --launcher command) and present
    /// its frames.
    Play(Play),
    /// Convert one frame file to PNG on the CPU.
    Snap {
        /// A 65032-byte frame file.
        frame: PathBuf,
        /// Output PNG path.
        out: PathBuf,
    },
}

/// Window presentation path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Present {
    /// surface; host/TCP displays (ssh -Y gives localhost:10.0) point to
    /// play.sh.
    Auto,
    /// winit window with a wgpu (Vulkan) surface.
    Surface,
    /// The guest's own X11 client (play.sh).
    X11,
}

/// Where the x11 presenter gets its RGB pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum X11Source {
    /// gpu with a discrete or integrated adapter, cpu otherwise.
    Auto,
    /// Offscreen wgpu palette pass and readback.
    Gpu,
    /// Direct palette expansion on the CPU.
    Cpu,
}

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
    /// A shell command line that runs the guest in place of wasm-direct, for
    /// example "polydoom-rngd --backend emulate --poly guest.poly --fast". It
    /// starts in the run directory with POLYDOOM_RUN set to it and speaks the
    /// same RUN/frame and RUN/input protocol.
    #[arg(long, allow_hyphen_values = true)]
    pub launcher: Option<String>,
    /// Extra DOOM arguments, appended after "-iwad <name>".
    #[arg(long, default_value = "", allow_hyphen_values = true)]
    pub args: String,
    /// Run directory (default /dev/shm/polydoom-<pid>, removed on exit).
    #[arg(long)]
    pub run_dir: Option<PathBuf>,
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
    /// Pixel source of the x11 presenter.
    #[arg(long, value_enum, default_value_t = X11Source::Auto)]
    pub x11_source: X11Source,
    /// Seconds between x11 presenter statistics lines on stderr (0 = summary
    /// only).
    #[arg(long, default_value_t = 5.0)]
    pub stats_every: f64,
}

impl Play {
    pub fn target_size(&self) -> (u32, u32) {
        let scale = self.scale.max(1);
        let height = if self.aspect { 240 } else { frame::HEIGHT };
        (frame::WIDTH * scale, height * scale)
    }

    pub fn aspect_ratio(&self) -> f32 {
        if self.aspect {
            4.0 / 3.0
        } else {
            frame::WIDTH as f32 / frame::HEIGHT as f32
        }
    }
}

fn snap(input: &PathBuf, out: &PathBuf) -> Result<(), String> {
    let frame = frame::Frame::read(input)
        .map_err(|error| format!("{}: {error}", input.display()))?;
    std::fs::write(out, png::encode_rgb(frame::WIDTH, frame::HEIGHT, &frame.rgb()))
        .map_err(|error| format!("{}: {error}", out.display()))?;
    println!(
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

/// Forwarded displays: the guest draws through its own X11 client.
fn guest_x11_hint() -> String {
    "the X11 window for ssh -Y displays comes from the guest itself: run contrib/polydoom/play.sh \
     (wasm-direct run with its own X11 client, RENDER scaling and keysym input)"
        .into()
}

fn windowed(play: &Play) -> Result<(), String> {
    let display = std::env::var("DISPLAY").unwrap_or_default();
    let wayland = std::env::var_os("WAYLAND_DISPLAY")
        .is_some_and(|value| !value.is_empty());
    let present = match play.present {
        Present::Auto if display_is_remote(&display) => {
            eprintln!(
                "polydoom-viewer: DISPLAY {display} crosses a network link"
            );
            Present::X11
        }
        Present::Auto if display.is_empty() && !wayland => {
            return Err("DISPLAY is empty: log in with ssh -Y -C (X11 forwarding) or start an X server".into());
        }
        other => other,
    };
    match present {
        Present::X11 => Err(guest_x11_hint()),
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
    let result = match &cli.command {
        Command::Play(play) if play.headless => headless::run(play),
        Command::Play(play) => windowed(play),
        Command::Snap { frame, out } => snap(frame, out),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("polydoom-viewer: {error}");
            ExitCode::FAILURE
        }
    }
}
