//! Run directory preparation, guest spawning, key injection and statistics.

use std::{
    fs,
    io::{self, Write},
    os::unix::{
        net::{UnixListener, UnixStream},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::Instant,
};

use wasm_direct_core::{
    primitive::Primitive,
    tracing::{debug, info, warn},
};

use crate::consts;
use crate::{
    Play,
    consts::run::{ACCEPT_POLL, LINK, NAMESPACE, WORK},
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
            libc::prctl(consts::PR_SET_PDEATHSIG, consts::SIGKILL);
            Ok(())
        })
    }
}

/// A spawned guest with its run directory and link endpoints.
pub struct Session {
    pub dir: PathBuf,
    pub child: Child,
    pub status: Option<ExitStatus>,
    pub frames: FrameReader,
    pub input: InputWriter,
    pub started: Instant,
    remove_dir: bool,
}

/// The canonical form of `path`; `what` names it in the error.
fn absolute(path: &Path, what: &str) -> Result<PathBuf, String> {
    fs::canonicalize(path)
        .map_err(|error| format!("{what} {}: {error}", path.display()))
}

/// Takes the guest's connection on `listener`; the guest's exit before it
/// connects ends the wait with its status.
fn accept(
    listener: &UnixListener,
    child: &mut Child,
) -> Result<UnixStream, String> {
    listener
        .set_nonblocking(true)
        .map_err(|error| format!("link: {error}"))?;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream
                    .set_nonblocking(false)
                    .map_err(|error| format!("link: {error}"))?;
                return Ok(stream);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if let Some(status) = child
                    .try_wait()
                    .map_err(|error| format!("guest: {error}"))?
                {
                    return Err(format!(
                        "the guest exited ({status}) before it linked"
                    ));
                }
                thread::sleep(ACCEPT_POLL);
            }
            Err(error) => return Err(format!("link: {error}")),
        }
    }
}

impl Session {
    /// Prepares the run directory, listens on its link socket, spawns the
    /// guest under wasm-direct with its argument text on standard input and
    /// takes its connection.
    pub fn start(play: &Play) -> Result<Self, String> {
        let iwad = play
            .iwad
            .as_ref()
            .ok_or_else(|| String::from("name the IWAD with --iwad"))
            .and_then(|iwad| absolute(iwad, "iwad"))?;

        let remove_dir = play.run_dir.is_none();
        let dir = play.run_dir.clone().unwrap_or_else(|| {
            PathBuf::from(format!("/dev/shm/polydoom-{}", std::process::id()))
        });
        fs::create_dir_all(&dir)
            .map_err(|error| format!("run dir {}: {error}", dir.display()))?;
        let dir = absolute(&dir, "run dir")?;
        let store = match &play.store {
            Some(store) => {
                fs::create_dir_all(store).map_err(|error| {
                    format!("store {}: {error}", store.display())
                })?;
                absolute(store, "store")?
            }
            None => dir.clone(),
        };

        // The IWAD under its own file name in the run directory, where the
        // guest imports it into the store from.
        let iwad_name = iwad
            .file_name()
            .ok_or_else(|| format!("iwad {} has a file name", iwad.display()))?
            .to_owned();
        let mut args = format!("-iwad {}", iwad_name.to_string_lossy());
        let link = dir.join(&iwad_name);
        if link.symlink_metadata().is_ok() {
            fs::remove_file(&link)
                .map_err(|error| format!("iwad link: {error}"))?;
        }
        std::os::unix::fs::symlink(&iwad, &link)
            .map_err(|error| format!("iwad link: {error}"))?;
        if !play.args.trim().is_empty() {
            args.push(' ');
            args.push_str(play.args.trim());
        }

        // The guest links to the viewer and keeps its files in the store.
        let socket = dir.join(LINK);
        if socket.symlink_metadata().is_ok() {
            fs::remove_file(&socket)
                .map_err(|error| format!("link socket: {error}"))?;
        }
        let listener = UnixListener::bind(&socket)
            .map_err(|error| format!("link socket: {error}"))?;
        args.push_str(&format!(
            " -polydoom-link {} -polydoom-store {}\n",
            socket.display(),
            store.display()
        ));

        let wasm_direct = play
            .wasm_direct
            .as_ref()
            .ok_or_else(|| String::from("name the runtime with --wasm-direct"))
            .and_then(|path| absolute(path, "wasm-direct"))?;
        let poly = play
            .poly
            .as_ref()
            .ok_or_else(|| String::from("name the guest with --poly"))
            .and_then(|path| absolute(path, "guest"))?;
        let mut child = tie_to_viewer(&mut Command::new(&wasm_direct))
            .current_dir(&dir)
            .args(["run", "--namespace", NAMESPACE, "--name", WORK])
            .arg(&poly)
            .stdin(Stdio::piped())
            .spawn()
            .map_err(|error| {
                format!("spawn {}: {error}", wasm_direct.display())
            })?;
        let linked = child
            .stdin
            .take()
            .ok_or_else(|| String::from("guest standard input"))
            .and_then(|mut stdin| {
                stdin
                    .write_all(args.as_bytes())
                    .map_err(|error| format!("guest arguments: {error}"))
            })
            .and_then(|()| accept(&listener, &mut child))
            .and_then(|stream| {
                frame::link(stream).map_err(|error| format!("link: {error}"))
            });
        let (frames, input) = match linked {
            Ok(ends) => ends,
            Err(error) => {
                if let Err(error) = child.kill() {
                    ::wasm_direct_core::tracing::warn!(
                        "failed to kill the guest process: {error}"
                    );
                }
                if let Err(error) = child.wait() {
                    ::wasm_direct_core::tracing::warn!(
                        "failed to wait for the guest process: {error}"
                    );
                }
                return Err(error);
            }
        };
        info!(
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

    /// The guest's exit status, or the viewer's stop.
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
            if let Err(error) = self.child.kill() {
                ::wasm_direct_core::tracing::warn!(
                    "failed to kill the guest process: {error}"
                );
            }
            if let Err(error) = self.child.wait() {
                ::wasm_direct_core::tracing::warn!(
                    "failed to wait for the guest process: {error}"
                );
            }
        }
        if self.remove_dir {
            if let Err(error) = fs::remove_dir_all(&self.dir) {
                ::wasm_direct_core::tracing::warn!(
                    "failed to remove the run directory: {error}"
                );
            }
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

    /// Queues every event whose tic has arrived.
    pub fn fire(&mut self, gametic: u32, input: &mut InputWriter) {
        while let Some(&(tic, key, pressed)) = self.events.get(self.next) {
            if tic > gametic {
                break;
            }
            input.push(key, pressed);
            debug!(
                "polydoom-viewer: inject tic {tic} (gametic {gametic}) key \
                 0x{key:02x} {} -> event count {}",
                if pressed { "down" } else { "up" },
                input.count()
            );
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
    /// A schedule writing into `dir` every `every` rendered frames.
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
            && (rendered == 1
                || (self.every > 0 && rendered.is_multiple_of(self.every)))
    }

    /// Writes one PNG of `rgb` named after the frame.
    pub fn save(&mut self, frame: &Frame, width: u32, height: u32, rgb: &[u8]) {
        let Some(dir) = &self.dir else { return };
        let path = dir.join(format!(
            "shot-seq{:06}-tic{:06}.png",
            frame.seq(),
            frame.gametic()
        ));
        match std::fs::write(
            &path,
            polydoom_pure::png::encode_rgb(width, height, rgb),
        ) {
            Ok(()) => {
                self.written += 1;
                self.last_seq = Some(frame.seq());
                info!("polydoom-viewer: shot {}", path.display());
            }
            Err(error) => {
                warn!("polydoom-viewer: shot {}: {error}", path.display());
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
    /// Counts one rendered frame.
    pub fn observe(&mut self, frame: &Frame) {
        self.rendered += 1;
        self.seq = frame.seq();
        self.gametic = frame.gametic();
    }

    /// The summary line of a run.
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
            "polydoom-viewer summary: mode={mode} frames_seen={} seq={} \
             gametic={} wall={wall:.3}s fps={:.2} guest_fps={:.2} \
             tics_per_s={:.2} shots={} input_events={} guest={}",
            self.rendered,
            self.seq,
            self.gametic,
            per_second(self.rendered.to_f64_rounded()),
            per_second(f64::from(self.seq)),
            per_second(f64::from(self.gametic)),
            shots.written,
            session.input.count(),
            session.status_text(),
        )
    }
}
