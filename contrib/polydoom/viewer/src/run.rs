//! Run directory preparation, guest spawning, key injection and statistics.

use std::{
    fs,
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus},
    time::Instant,
};

use crate::{
    Play,
    frame::{self, Frame, FrameReader, InputWriter},
    keys,
};

/// The guest receives SIGKILL when the viewer dies (an ssh session that
/// drops takes the whole game down with it).
fn tie_to_viewer(command: &mut Command) -> &mut Command {
    // SAFETY: prctl is async-signal-safe and touches only the child's own
    // state.
    unsafe {
        command.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            Ok(())
        })
    }
}

pub const NAMESPACE: &str = "polydoom";
pub const WORK: &str = "play";

/// A spawned guest with its run directory and protocol endpoints.
pub struct Session {
    pub dir: PathBuf,
    pub child: Child,
    pub status: Option<ExitStatus>,
    pub frames: FrameReader,
    pub input: InputWriter,
    pub started: Instant,
    remove_dir: bool,
}

fn absolute(path: &Path, what: &str) -> Result<PathBuf, String> {
    fs::canonicalize(path)
        .map_err(|error| format!("{what} {}: {error}", path.display()))
}

impl Session {
    pub fn start(play: &Play) -> Result<Self, String> {
        let iwad = match (&play.iwad, &play.launcher) {
            (Some(iwad), _) => Some(absolute(iwad, "iwad")?),
            (None, Some(_)) => None,
            (None, None) => return Err("name the IWAD with --iwad".into()),
        };

        let remove_dir = play.run_dir.is_none();
        let dir = play.run_dir.clone().unwrap_or_else(|| {
            PathBuf::from(format!("/dev/shm/polydoom-{}", std::process::id()))
        });
        fs::create_dir_all(&dir)
            .map_err(|error| format!("run dir {}: {error}", dir.display()))?;
        let dir = absolute(&dir, "run dir")?;
        let write = |name: &str, bytes: &[u8]| {
            fs::write(dir.join(name), bytes)
                .map_err(|error| format!("{name}: {error}"))
        };

        let mut args = String::new();
        if let Some(iwad) = &iwad {
            let iwad_name = iwad
                .file_name()
                .ok_or_else(|| {
                    format!("iwad {} has a file name", iwad.display())
                })?
                .to_owned();
            args = format!("-iwad {}", iwad_name.to_string_lossy());
            let link = dir.join(&iwad_name);
            if link.symlink_metadata().is_ok() {
                fs::remove_file(&link)
                    .map_err(|error| format!("iwad link: {error}"))?;
            }
            std::os::unix::fs::symlink(iwad, &link)
                .map_err(|error| format!("iwad link: {error}"))?;
        }
        if !play.args.trim().is_empty() {
            if !args.is_empty() {
                args.push(' ');
            }
            args.push_str(play.args.trim());
        }
        // The guest keeps the file protocol (RUN/frame, RUN/input) for the
        // viewer.
        if !args.is_empty() {
            args.push(' ');
        }
        args.push_str("-polydoom-files");
        args.push('\n');
        write("polydoom.args", args.as_bytes())?;

        write("input", &[0; frame::INPUT_BYTES])?;
        write("frame", &[0; frame::FRAME_BYTES])?;
        let frames = FrameReader::open(&dir.join("frame"))
            .map_err(|error| format!("frame: {error}"))?;
        let input = InputWriter::open(&dir.join("input"))
            .map_err(|error| format!("input: {error}"))?;

        let child = match &play.launcher {
            Some(launcher) => tie_to_viewer(&mut Command::new("sh"))
                .current_dir(&dir)
                .env("POLYDOOM_RUN", &dir)
                .arg("-c")
                .arg(format!("exec {launcher}"))
                .spawn()
                .map_err(|error| {
                    format!("spawn launcher {launcher:?}: {error}")
                })?,
            None => {
                let wasm_direct = play.wasm_direct.as_ref().ok_or(
                    "name the runtime with --wasm-direct or pass --launcher",
                )?;
                let wasm_direct = absolute(wasm_direct, "wasm-direct")?;
                let poly = absolute(
                    play.poly.as_ref().ok_or(
                        "name the guest with --poly or pass --launcher",
                    )?,
                    "guest",
                )?;
                tie_to_viewer(&mut Command::new(&wasm_direct))
                    .current_dir(&dir)
                    .args(["run", "--namespace", NAMESPACE, "--name", WORK])
                    .arg(&poly)
                    .spawn()
                    .map_err(|error| {
                        format!("spawn {}: {error}", wasm_direct.display())
                    })?
            }
        };
        eprintln!(
            "polydoom-viewer: run dir {} | args \"{}\" | guest pid {}",
            dir.display(),
            args.trim(),
            child.id()
        );
        Ok(Self {
            dir,
            child,
            status: None,
            frames,
            input,
            started: Instant::now(),
            remove_dir,
        })
    }

    /// Records and returns the guest's exit status once it has exited.
    pub fn exited(&mut self) -> Option<ExitStatus> {
        if self.status.is_none() {
            self.status = self.child.try_wait().ok().flatten();
        }
        self.status
    }

    pub fn status_text(&self) -> String {
        match self.status {
            Some(status) => format!("exited({status})"),
            None => "stopped-by-viewer".into(),
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if self.status.is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        if self.remove_dir {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

/// Key events scheduled by observed gametic.
pub struct Injector {
    events: Vec<(u32, u8, bool)>,
    next: usize,
}

impl Injector {
    /// Parses `TIC:KEY:down|up` entries separated by commas.
    pub fn parse(spec: &str) -> Result<Self, String> {
        let mut events = Vec::new();
        for entry in spec
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
        {
            let mut parts = entry.splitn(3, ':');
            let (Some(tic), Some(key), Some(action)) =
                (parts.next(), parts.next(), parts.next())
            else {
                return Err(format!(
                    "inject entry {entry:?} uses the form TIC:KEY:down|up"
                ));
            };
            let tic = tic
                .parse::<u32>()
                .map_err(|error| format!("inject tic {tic:?}: {error}"))?;
            let key = keys::from_name(key).ok_or_else(|| {
                format!("inject key {key:?} names a known key")
            })?;
            let pressed = match action {
                "down" | "press" => true,
                "up" | "release" => false,
                other => {
                    return Err(format!(
                        "inject action {other:?} is down or up"
                    ));
                }
            };
            events.push((tic, key, pressed));
        }
        events.sort_by_key(|event| event.0);
        Ok(Self { events, next: 0 })
    }

    /// Writes every event whose tic has arrived.
    pub fn fire(&mut self, gametic: u32, input: &mut InputWriter) {
        while let Some(&(tic, key, pressed)) = self.events.get(self.next) {
            if tic > gametic {
                break;
            }
            match input.push(key, pressed) {
                Ok(()) => eprintln!(
                    "polydoom-viewer: inject tic {tic} (gametic {gametic}) key 0x{key:02x} {} -> ring count {}",
                    if pressed { "down" } else { "up" },
                    input.count()
                ),
                Err(error) => {
                    eprintln!("polydoom-viewer: inject write: {error}")
                }
            }
            self.next += 1;
        }
    }
}

/// Screenshot schedule.
pub struct Shots {
    pub dir: Option<PathBuf>,
    pub every: u64,
    pub written: u64,
    pub last_seq: Option<u32>,
}

impl Shots {
    pub fn new(dir: Option<PathBuf>, every: u64) -> Result<Self, String> {
        if let Some(dir) = &dir {
            fs::create_dir_all(dir).map_err(|error| {
                format!("shot dir {}: {error}", dir.display())
            })?;
        }
        Ok(Self {
            dir,
            every,
            written: 0,
            last_seq: None,
        })
    }

    /// Shots cover the first rendered frame and every `every`-th one.
    pub fn due(&self, rendered: u64) -> bool {
        self.dir.is_some()
            && (rendered == 1 || (self.every > 0 && rendered % self.every == 0))
    }

    pub fn save(&mut self, frame: &Frame, width: u32, height: u32, rgb: &[u8]) {
        let Some(dir) = &self.dir else { return };
        let path = dir.join(format!(
            "shot-seq{:06}-tic{:06}.png",
            frame.seq(),
            frame.gametic()
        ));
        match std::fs::write(&path, polydoom_pure::png::encode_rgb(width, height, rgb)) {
            Ok(()) => {
                self.written += 1;
                self.last_seq = Some(frame.seq());
                eprintln!("polydoom-viewer: shot {}", path.display());
            }
            Err(error) => {
                eprintln!("polydoom-viewer: shot {}: {error}", path.display())
            }
        }
    }
}

/// Counters for the summary line.
#[derive(Default)]
pub struct Stats {
    pub rendered: u64,
    pub seq: u32,
    pub gametic: u32,
}

impl Stats {
    pub fn observe(&mut self, frame: &Frame) {
        self.rendered += 1;
        self.seq = frame.seq();
        self.gametic = frame.gametic();
    }

    pub fn summary(
        &self,
        session: &Session,
        shots: &Shots,
        mode: &str,
    ) -> String {
        let wall = session.started.elapsed().as_secs_f64();
        let per_second =
            |count: f64| if wall > 0.0 { count / wall } else { 0.0 };
        format!(
            "polydoom-viewer summary: mode={mode} frames_seen={} seq={} gametic={} wall={wall:.3}s fps={:.2} guest_fps={:.2} tics_per_s={:.2} shots={} input_events={} guest={}",
            self.rendered,
            self.seq,
            self.gametic,
            per_second(self.rendered as f64),
            per_second(f64::from(self.seq)),
            per_second(f64::from(self.gametic)),
            shots.written,
            session.input.count(),
            session.status_text(),
        )
    }
}
