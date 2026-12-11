//! The remote desktop of the controller.

mod consts;
mod monitor;
#[cfg(any(test, all(target_os = "linux", target_arch = "aarch64")))]
mod tiles;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
mod vpx;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
mod vpx_abi;

cfg_select! {
    target_os = "linux" => {
        mod input;

        use wasm_direct_core::{
            builtins::fs_stream,
            fs::{self, File, FileOptions},
            futures::TryStreamExt,
            path::PathBuf,
        };
        use wasm_direct_x11::{Display, clipboard::Clipboard, drag};

        use crate::os::linux::setsockopt;

        use self::consts::{
            ACTIVE, AUTH, AUTHORITY_SET, COMMAND_LINE, DESKTOP_DIR, DIRS,
            DISPLAY_HEAD, DISPLAY_SET, HOME_MARK, PAGE, PASSWD, PASSWD_FIELD,
            PASSWD_HOME, PROCESSES, PROGRAM, PULSE_SET, PULSE_TAIL, SEPARATOR,
            SESSIONS, TARGETS, TEXTS, UID_SET, URI_END, URI_FILE, URI_KEEP,
            USER_SET,
        };
        use self::input::Input;
    }
    target_os = "macos" => {
        mod tap;

        use core::{
            ffi::{CStr, c_char, c_void},
            ptr, slice,
        };

        use wasm_direct_core::{builtins::fs::mkdir, fs, path::PathBuf};

        use crate::os::macos::{
            CFDataCreate, CFDataGetBytePtr, CFDataGetLength, CFRelease,
            CFStringCreateWithCString, CGEventCreateKeyboardEvent,
            CGEventCreateMouseEvent, CGEventCreateScrollWheelEvent,
            CGEventPost, CGEventSetFlags, PASTEBOARD, PLAIN_TEXT, PW_DIR,
            PasteboardClear, PasteboardCopyItemFlavorData, PasteboardCreate,
            PasteboardGetItemIdentifier, PasteboardPutItemFlavor,
            PasteboardSynchronize, Point, SCDynamicStoreCopyConsoleUser, TAP,
            UNIT_LINE, UTF8, getpwuid, getuid, setsockopt,
        };

        use self::{
            consts::{
                BUTTON, BUTTONS, BYPASS, BYPASS_KEY, HOME_ENV, HOME_ID, KEY,
                KEY_END, KEYS, MANAGED, MANAGED_ACCESS, MANAGED_CREATE,
                MANAGED_MODE, MOVES, PKILL, PLUTIL, POINTER, PREFERENCE_WAIT,
                REREAD, SEPARATOR, TAP_PARSE, TAP_RATE, TAP_SOURCE, TRUE,
                UNMATCHED, WHEEL_DOWN, WHEEL_UP,
            },
            tap::Tap,
        };
    }
    windows => {
        use alloc::vec;
        use core::{ptr, slice};

        use wasm_direct_core::{error::bail, primitive::ShortPrimitive as _};

        use crate::os::windows::{
            CF_UNICODETEXT, CloseClipboard, CoTaskMemFree, EmptyClipboard,
            Event, FOLDERID_DESKTOP, GMEM_MOVEABLE, GetClipboardData,
            GetExtendedTcpTable, GlobalAlloc, GlobalFree, GlobalLock,
            GlobalSize, GlobalUnlock, INPUT_KEYBOARD, INPUT_MOUSE, Input,
            KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE,
            KeyInput, MOUSEEVENTF_WHEEL, MouseInput, OpenClipboard,
            SHGetKnownFolderPath, SendInput, SetClipboardData, SetCursorPos,
            WHEEL_DELTA, setsockopt,
        };

        use self::consts::{
            BUTTON, BUTTONS, EXTENDED, HOME_ENV, HOME_ID, KEY, LISTENER_ROW,
            LISTENERS, MORE, PLAIN, POINTER, SEPARATOR, WHEEL_DOWN, WHEEL_UP,
        };
    }
    _ => {}
}

use alloc::{collections::VecDeque, format, rc::Rc, string::String, vec::Vec};
use core::{
    cell::Cell,
    future,
    net::{SocketAddr, SocketAddrV4},
    pin::pin,
    str,
};

use serde::{Deserialize, Serialize};
use wasm_direct_core::{
    builtins::{pipe, process, socket, time},
    clap::{Arg, ArgAction, ArgMatches, Command},
    error::{Error, ErrorKind},
    fd::{AsRawFd, OwnedFd, RawFd},
    future::spawn_local,
    futures::{
        Stream, StreamExt,
        future::{Either, Fuse, FusedFuture, FutureExt, select},
    },
    pipe::{Pipe2, TypedPipe2, TypedTx},
    result::Result,
    serde::{BytesDeserialize, BytesSerialize},
};
use wasm_direct_http::{HttpHandle, HttpResponse, WebSocketFrame};

use crate::http::Http;

use self::consts::{
    AUTHORITY_ENV, AUTHORITY_ID, AVC_INPUT, AVC_PARSE, BACKLOG, BINARY, CHUNK,
    CLIPBOARD_GET, CLIPBOARD_SET, CLOSED, CLOSING, CONTENT_TYPE, DESKTOP,
    DISPLAY_ENV, DISPLAY_ID, DROP, ENV, FRAMES, HANDSHAKE, HEAD, HEAD_LIMIT,
    HEAR, ID, JSON, KEEPALIVE, LAUNCH, LENGTH, LOOPBACK, PICTURE_LIMIT, PORTS,
    QUEUE, QUIET, RAW_VIDEO, ROUTE, SENDING, SILENT, SINK, SINK_PORT, SOUND,
    SOUND_ENCODE, SOUND_SOURCE, SOUNDS, SOURCE, START, STATUS, TEXT, UPGRADED,
    VIDEO, VIDEO_MUX, VIEW, VP8_ENCODE, WAIT, WORKING,
};
use self::monitor::{Monitor, Resolution};

#[derive(Clone, Copy)]
enum Codec {
    Vp8 = 1,
    Avc = 2,
}

const CLIPBOARD_READY_JSON: &[u8] = br#"{"type":"clipboard-ready"}"#;
const CLIPBOARD_SET_JSON: &[u8] = br#"{"type":"clipboard-set"}"#;
const CLIPBOARD_GET_ERROR_JSON: &[u8] =
    br#"{"type":"clipboard-error","operation":"get"}"#;
const CLIPBOARD_SET_ERROR_JSON: &[u8] =
    br#"{"type":"clipboard-error","operation":"set"}"#;
const SOUND_READY_JSON: &[u8] = br#"{"type":"sound-ready"}"#;

/// An order of the remote desktop owner.
enum Order {
    /// A viewer joins: the descriptor of its frame receiver names it, and the
    /// owner takes the sending end of its frame pipe.
    Join(RawFd, TypedTx<Vec<u8>>, Option<Monitor>, u32, u8),
    /// The viewer the descriptor names leaves.
    Leave(RawFd),
    /// One encoded frame of the screen, with its video message header.
    Frame(u64, Vec<u8>),
    /// The capture pipeline ended its stream.
    Ended(u64),
    /// The viewer the descriptor names turns the sound of the screen on, or
    /// off.
    Hear(RawFd, bool),
    /// One packet of the sound pipeline after `SOUND`.
    Sound(Vec<u8>),
    /// The sound pipeline ended its stream.
    Hushed,
}

// 교시: "원격 데스크톱에서 클립보드는 항상 동기화되어야 하므로"
/// One text message of the owner to a viewer, in the control form of the
/// original console (`control` of `assets/desktop.js`).
#[derive(Serialize)]
#[serde(rename_all = "kebab-case", tag = "type")]
enum Answer<'a> {
    /// The text of the clipboard of this machine.
    Clipboard { text: &'a str },
    /// The folder of the desktop of the user of the screen, where the files
    /// the viewer drops go.
    Folder { path: &'a str },
}

// 교시: "물론 로컬 컨트롤러가 있으면 이를 항상 우선한다."
/// The files a viewer drags out of the page onto the screen of this
/// machine, `POST /v1/desktop/drop`: their paths and the point of the screen
/// they leave the page at.
#[derive(Deserialize)]
struct Dropping {
    paths: Vec<String>,
    x: i32,
    y: i32,
}

/// The answer of a drop, in the form of the native file drag of the
/// original controller: whether the window took the files, and their count.
#[derive(Serialize)]
struct Dropped {
    accepted: bool,
    count: usize,
}

// 교시: "원격 데스크톱도 마찬가지다, 로컬 컨트롤러가 없다면 원격 데스크톱도
// 없다." and "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와
// HTTP 프로토콜 상에서 통신하는 것을 원칙으로 한다." and "아무 요청이 없는
// 상태에서는 프로세서 사용량이 0에 가까워야 한다."
/// The remote desktop owner of the controller: the local HTTP owner upgrades
/// `GET /v1/desktop` to a WebSocket of wasm-direct-http, and each binary
/// video message carries one encoded frame of the screen. One capture pipeline
/// of GStreamer, started through the process start of wasm-direct-core while
/// one viewer or more stands, hands its pictures as one multipart stream
/// to a loopback socket of the owner; the owner hands each picture to
/// every viewer and ends the pipeline with the last viewer, so the
/// controller at rest holds zero pipelines and its owner waits on the eDMA
/// read of its pipe. Each message of a viewer is the input of the pointer,
/// a button or a key, which the X display of this machine takes on Linux.
/// A capture pipeline that fails to start leaves its fault as one line of
/// the log of the controller.
pub struct Desktop {
    queue: TypedPipe2<Option<Order>>,
    session_count: Rc<Cell<u32>>,
    display: Option<String>,
    authority: Option<String>,
    home: Option<String>,
    log: TypedTx<String, RawFd>,
}

struct DesktopSettings {
    display: Option<String>,
    authority: Option<String>,
    home: Option<String>,
}

struct Feed {
    serial: u64,
    monitor: Option<Monitor>,
    bitrate_kbps: u32,
    fps: u8,
    viewers: Vec<(RawFd, TypedTx<Vec<u8>>)>,
    capture: Option<(u64, bool)>,
}

#[derive(Serialize)]
struct Monitors {
    monitors: Vec<Monitor>,
    #[serde(rename = "bitrateSelection")]
    bitrate_selection: bool,
    #[serde(rename = "fpsSelection")]
    fps_selection: bool,
}

const MONITORS: &str = "^/v1/desktop/monitors$";
const MONITOR: &str = "^/v1/desktop/monitors/[0-9]+$";
const MONITOR_VIEW: &str = "^/v1/desktop/[0-9a-f-]+/monitors/[0-9]+$";

const DEFAULT_BITRATE_KBPS: u32 = 12_000;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct StreamOptions {
    resolution: Option<Resolution>,
    bitrate_kbps: Option<u32>,
    fps: Option<u8>,
}

impl StreamOptions {
    fn from_query(query: Option<&str>, selected: bool) -> Result<Self> {
        let mut options = Self::default();
        for parameter in query.into_iter().flat_map(|query| query.split('&')) {
            match parameter.split_once('=') {
                Some(("resolution", value))
                    if selected && options.resolution.is_none() =>
                {
                    options.resolution = Some(Resolution::parse(value)?);
                }
                Some(("fps", value)) if options.fps.is_none() => {
                    options.fps = Some(match value {
                        "30" => 30,
                        "60" => 60,
                        "120" => 120,
                        _ => return Err(ErrorKind::InvalidInput.into()),
                    });
                }
                Some(("bitrateKbps", value))
                    if options.bitrate_kbps.is_none() =>
                {
                    options.bitrate_kbps = Some(
                        value
                            .parse::<u32>()
                            .ok()
                            .filter(|rate| (4_000..=50_000).contains(rate))
                            .ok_or(ErrorKind::InvalidInput)?,
                    );
                }
                _ => return Err(ErrorKind::InvalidInput.into()),
            }
        }
        Ok(options)
    }
}

impl DesktopSettings {
    async fn monitors(&self) -> Result<Vec<Monitor>> {
        monitor::list(self.display.as_deref(), self.authority.as_deref()).await
    }

    async fn selected(
        &self,
        handle: &HttpHandle,
        resolution: Option<Resolution>,
    ) -> Result<Monitor> {
        let id = handle
            .path()
            .rsplit('/')
            .next()
            .and_then(|id| id.parse::<u32>().ok())
            .ok_or(ErrorKind::NotFound)?;
        self.monitors()
            .await?
            .into_iter()
            .find(|monitor| monitor.id() == id)
            .map(|monitor| monitor.with_resolution(resolution))
            .ok_or_else(|| ErrorKind::NotFound.into())
    }
}

fn sessions(feeds: &[Feed]) -> usize {
    feeds.iter().map(|feed| feed.viewers.len()).sum()
}

impl Desktop {
    /// Adds the switch `--desktop` of the subsystem, also taken from its
    /// environment value `WASM_DIRECT_CONTROLLER_DESKTOP`, the X display of
    /// the input of its viewers on Linux, `--desktop-display` and
    /// `--desktop-authority` (`DISPLAY`, `XAUTHORITY`), and the home of the
    /// user of the controller on Windows and macOS, `--desktop-home`
    /// (`USERPROFILE`, `HOME`), to the Clap command.
    pub fn switch(command: Command) -> Command {
        let switch = Arg::new(ID).long(ID).env(ENV).action(ArgAction::SetTrue);
        let display = Arg::new(DISPLAY_ID).long(DISPLAY_ID).env(DISPLAY_ENV);
        let authority =
            Arg::new(AUTHORITY_ID).long(AUTHORITY_ID).env(AUTHORITY_ENV);
        let command = command.arg(switch).arg(display).arg(authority);
        cfg_select! {
            target_os = "linux" => command,
            _ => command.arg(Arg::new(HOME_ID).long(HOME_ID).env(HOME_ENV)),
        }
    }

    /// Opens the owner, which hands each line of its faults to the log owner
    /// through `log`, when the switch stands in `switches`, else answers
    /// `None`.
    pub async fn open(
        switches: &ArgMatches,
        log: TypedTx<String, RawFd>,
    ) -> Result<Option<Self>> {
        if !switches.get_flag(ID) {
            return Ok(None);
        }
        let queue = pipe::pipe2(QUEUE).await?;
        let display = switches.get_one::<String>(DISPLAY_ID).cloned();
        let authority = switches.get_one::<String>(AUTHORITY_ID).cloned();
        let home = cfg_select! {
            target_os = "linux" => None,
            _ => switches.get_one::<String>(HOME_ID).cloned(),
        };
        Ok(Some(Self {
            queue,
            session_count: Rc::default(),
            display,
            authority,
            home,
            log,
        }))
    }

    /// Registers capture routes for the HTTP owner on the peer network.
    pub fn register(&self, http: &mut Http) {
        self.register_routes(http, None, None);
    }

    // 교시: "원격 데스크톱도 마찬가지다, 로컬 컨트롤러가 없다면 원격
    // 데스크톱도 없다." and "VPN 홀펀칭 외 목적의 중계란 없다." and "로컬이든
    // 원격이든 리소스에 대한 모든 접근은 로컬 컨트롤러를 통해야 한다."
    /// Registers capture routes for the local HTTP owner. Its own controller
    /// ID uses local capture, while other IDs require a peer listener.
    pub fn register_local(
        &self,
        http: &mut Http,
        local_id: &str,
        peer: Option<fn(&str) -> Option<SocketAddr>>,
    ) {
        self.register_routes(http, Some(local_id), peer);
    }

    fn register_routes(
        &self,
        http: &mut Http,
        local_id: Option<&str>,
        peer: Option<fn(&str) -> Option<SocketAddr>>,
    ) {
        let queue = self.queue.tx.detach();
        let settings = Rc::new(DesktopSettings {
            display: self.display.clone(),
            authority: self.authority.clone(),
            home: self.home.clone(),
        });
        let dropping = Rc::clone(&settings);
        let local_id = local_id.map(Rc::<str>::from);
        for (route, selected, keyed) in [
            (ROUTE, false, false),
            (MONITOR, true, false),
            (VIEW, false, true),
            (MONITOR_VIEW, true, true),
        ] {
            let identity = if keyed {
                let Some(id) = &local_id else { continue };
                Some(Rc::clone(id))
            } else {
                None
            };
            let settings = Rc::clone(&settings);
            http.register(route, move || {
                let identity = identity.clone();
                let settings = Rc::clone(&settings);
                Some(move |handle: HttpHandle| {
                    let identity = identity.clone();
                    let settings = Rc::clone(&settings);
                    async move {
                        if let Some(identity) = identity
                            && handle.path().split('/').nth(3)
                                != Some(&*identity)
                        {
                            return match peer {
                                Some(peer) => Self::view(handle, peer).await,
                                None => {
                                    Http::fault(
                                        handle,
                                        ErrorKind::NotFound.into(),
                                    )
                                    .await
                                }
                            };
                        }
                        let options = match StreamOptions::from_query(
                            handle.query_str(),
                            selected,
                        ) {
                            Ok(options) => options,
                            Err(error) => {
                                return Http::fault(handle, error).await;
                            }
                        };
                        let monitor = if selected {
                            match settings
                                .selected(&handle, options.resolution)
                                .await
                            {
                                Ok(monitor) => Some(monitor),
                                Err(error) => {
                                    return Http::fault(handle, error).await;
                                }
                            }
                        } else {
                            None
                        };
                        let bitrate_kbps = options
                            .bitrate_kbps
                            .unwrap_or(DEFAULT_BITRATE_KBPS);
                        let requested = options.fps.unwrap_or(60);
                        let fps =
                            monitor.as_ref().map_or(requested, |monitor| {
                                monitor.limit_fps(requested)
                            });
                        Self::serve(
                            handle,
                            queue,
                            &settings,
                            monitor,
                            bitrate_kbps,
                            fps,
                        )
                        .await
                    }
                })
            });
        }
        http.register(MONITORS, move || {
            let settings = Rc::clone(&settings);
            Some(move |handle| {
                let settings = Rc::clone(&settings);
                async move {
                    let body = async {
                        let monitors = settings.monitors().await?;
                        Monitors {
                            monitors,
                            bitrate_selection: true,
                            fps_selection: true,
                        }
                        .to_json_bytes()
                        .await
                    };
                    match body.await {
                        Ok(body) => {
                            let mut response = Http::ok(handle).await?;
                            response.append_header(CONTENT_TYPE, JSON);
                            response.body(body).await
                        }
                        Err(error) => Http::fault(handle, error).await,
                    }
                }
            })
        });
        http.register(DROP, move || {
            let settings = Rc::clone(&dropping);
            Some(move |handle| {
                let settings = Rc::clone(&settings);
                async move { Self::offer(handle, &settings).await }
            })
        })
    }

    /// Registers routes that forward controller IDs to the peer network.
    pub fn reach(http: &mut Http, peer: fn(&str) -> Option<SocketAddr>) {
        for route in [VIEW, MONITOR_VIEW] {
            http.register(route, move || {
                Some(move |handle| Self::view(handle, peer))
            });
        }
    }

    // 교시: "물론 로컬 컨트롤러가 있으면 이를 항상 우선한다."
    /// Answers `POST /v1/desktop/drop` in JSON: the files of its body leave
    /// on the window of the screen at its point, through `drop_files` on
    /// the X display `display` with the Xauthority file `authority`, the
    /// native file drag of the original controller; a fault answers its
    /// status.
    async fn offer(
        mut handle: HttpHandle,
        settings: &DesktopSettings,
    ) -> Result<HttpResponse> {
        let body = async {
            let Dropping { paths, x, y } =
                handle.body().await?.parse_json_bytes().await?;
            let (display, authority) =
                (settings.display.as_deref(), settings.authority.as_deref());
            drop_files(display, authority, &paths, x, y).await?;
            let count = paths.len();
            Dropped {
                accepted: true,
                count,
            }
            .to_json_bytes()
            .await
        };
        let body = match body.await {
            Ok(body) => body,
            Err(error) => return Http::fault(handle, error).await,
        };
        let mut response = Http::ok(handle).await?;
        response.append_header(CONTENT_TYPE, JSON);
        response.body(body).await
    }

    // 교시: "하단 바 (VPN 연결 수, 원격 데스크톱 세션 숫자, 파일시스템 마운트
    // 수 등 수량을 아주 간단히 보여주고"
    /// Reads the most recent session count without waiting for a capture
    /// pipeline to produce its first frame.
    pub fn sessions(&self) -> impl AsyncFn() -> Result<u32> + Clone + use<> {
        let sessions = Rc::clone(&self.session_count);
        async move || Ok(sessions.get())
    }

    /// The stop of the owner, for the end of the controller.
    pub fn stop(&self) -> impl Future<Output = Result<()>> + use<> {
        let queue = self.queue.tx.detach();
        async move { queue.send(None).await }
    }

    // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각
    // 반응하고"
    /// Hands each picture of the capture pipeline to every viewer until the
    /// stop, starting the pipeline with the first viewer and ending it with
    /// the last one, and starting a fresh one at that end for a viewer who
    /// joined meanwhile, each order that moves the count of the viewers
    /// handed to `changed`, when given; at the stop every viewer leaves and
    /// the pipeline ends, and the owner releases its process once its
    /// stream ends.
    pub async fn run(
        self,
        changed: Option<impl AsyncFn() -> Result<()>>,
    ) -> Result<()> {
        cfg_select! {
            target_os = "macos" => {
                // 교시: "사용자는 컨트롤러를 설치하는 것으로, 해당 PC 의 모든
                // 권한을 제공하는 것에 동의한 것이다."
                if let Err(error) = bypass().await {
                    let line = format!(
                        "failed to skip the approval of the capture: {error}"
                    );
                    let _ = self.log.send(line).await;
                }
            }
            _ => {}
        }
        let mut feeds = Vec::<Feed>::new();
        let mut kept = Vec::new();
        let mut serial = 0_u64;
        let mut previous_encoder = None;
        let mut hearing = Vec::new();
        let mut sound = None;
        let served = loop {
            let order = match self.queue.rx.next().await {
                Ok(Some(order)) => order,
                Ok(None) => break Ok(()),
                Err(error) => break Err(error),
            };
            match order {
                Order::Join(id, viewer, monitor, bitrate_kbps, fps) => {
                    if let Some(feed) = feeds.iter_mut().find(|feed| {
                        feed.monitor == monitor
                            && feed.bitrate_kbps == bitrate_kbps
                            && feed.fps == fps
                    }) {
                        feed.viewers.push((id, viewer));
                    } else {
                        serial = serial.wrapping_add(1);
                        let mut feed = Feed {
                            serial,
                            monitor,
                            bitrate_kbps,
                            fps,
                            viewers: alloc::vec![(id, viewer)],
                            capture: None,
                        };
                        self.begin(&mut feed, &mut previous_encoder).await;
                        if feed.capture.is_some() {
                            feeds.push(feed);
                        }
                    }
                }
                Order::Leave(id) => {
                    hearing.retain(|viewer| *viewer != id);
                    if let Some(feed) = feeds.iter_mut().find(|feed| {
                        feed.viewers.iter().any(|(viewer, _)| *viewer == id)
                    }) {
                        feed.viewers.retain(|(viewer, _)| *viewer != id);
                        if feed.viewers.is_empty() {
                            end(&mut feed.capture).await;
                        }
                    }
                    if hearing.is_empty() {
                        end(&mut sound).await;
                    }
                }
                Order::Hear(id, true) => {
                    if !hearing.contains(&id) {
                        hearing.push(id);
                    }
                    if sound.is_none() {
                        sound = self.hear().await;
                    }
                }
                Order::Hear(id, false) => {
                    hearing.retain(|viewer| *viewer != id);
                    if hearing.is_empty() {
                        end(&mut sound).await;
                    }
                }
                Order::Sound(mut packet) => {
                    let mut listeners = feeds
                        .iter()
                        .flat_map(|feed| &feed.viewers)
                        .filter(|(id, _)| hearing.contains(id))
                        .peekable();
                    while let Some((_, viewer)) = listeners.next() {
                        let sound = match listeners.peek() {
                            Some(_) => packet.clone(),
                            None => core::mem::take(&mut packet),
                        };
                        let _ = viewer.send(sound).await;
                    }
                }
                Order::Hushed => release(&mut sound).await,
                Order::Frame(serial, mut frame) => {
                    let Some(feed) =
                        feeds.iter_mut().find(|feed| feed.serial == serial)
                    else {
                        continue;
                    };
                    let viewers = &mut feed.viewers;
                    let last = viewers.len().saturating_sub(1);
                    kept.reserve(viewers.len());
                    for (at, (id, viewer)) in viewers.drain(..).enumerate() {
                        // The last viewer takes the picture itself, so one
                        // viewer, the usual case, costs no copy of it.
                        let picture = match at == last {
                            true => core::mem::take(&mut frame),
                            false => frame.clone(),
                        };
                        if viewer.send(picture).await.is_ok() {
                            kept.push((id, viewer));
                        }
                    }
                    core::mem::swap(viewers, &mut kept);
                    if viewers.is_empty() {
                        end(&mut feed.capture).await;
                    }
                }
                Order::Ended(serial) => {
                    if let Some(index) =
                        feeds.iter().position(|feed| feed.serial == serial)
                    {
                        let mut feed = feeds.swap_remove(index);
                        let asked = matches!(feed.capture, Some((_, true)));
                        release(&mut feed.capture).await;
                        if asked && !feed.viewers.is_empty() {
                            self.begin(&mut feed, &mut previous_encoder).await;
                            if feed.capture.is_some() {
                                feeds.push(feed);
                            }
                        } else {
                            leave(&mut feed.viewers).await;
                        }
                    }
                }
            }
            let sessions = u32::try_from(sessions(&feeds)).unwrap_or(u32::MAX);
            if self.session_count.replace(sessions) != sessions
                && let Some(changed) = &changed
                && let Err(error) = changed().await
            {
                let line = format!(
                    "failed to hand the change of the viewers: {error}"
                );
                let _ = self.log.send(line).await;
            }
        };
        self.session_count.set(0);
        for feed in &mut feeds {
            leave(&mut feed.viewers).await;
            end(&mut feed.capture).await;
        }
        end(&mut sound).await;
        while !feeds.is_empty() || sound.is_some() {
            match self.queue.rx.next().await {
                Ok(Some(Order::Ended(serial))) => {
                    if let Some(index) =
                        feeds.iter().position(|feed| feed.serial == serial)
                    {
                        release(&mut feeds.swap_remove(index).capture).await;
                    }
                }
                Ok(Some(Order::Hushed)) => release(&mut sound).await,
                Ok(_) => {}
                Err(_) => {
                    for feed in &mut feeds {
                        release(&mut feed.capture).await;
                    }
                    release(&mut sound).await;
                    break;
                }
            }
        }
        let closed = self.queue.rx.close().await;
        served.and(closed).and(self.queue.tx.close().await)
    }

    /// Starts the capture pipeline for `viewers`, who leave when it fails to
    /// start.
    async fn begin(&self, feed: &mut Feed, previous: &mut Option<usize>) {
        match self
            .start(
                feed.serial,
                feed.monitor.as_ref(),
                feed.bitrate_kbps,
                feed.fps,
                previous,
            )
            .await
        {
            Ok(process) => feed.capture = Some((process, false)),
            Err(error) => {
                let line = format!("failed to start the capture: {error}");
                let _ = self.log.send(line).await;
                leave(&mut feed.viewers).await;
            }
        }
    }

    /// Starts with the last working AVC pipeline, then tries the remaining
    /// pipelines in preference order until one produces a complete access unit.
    async fn start(
        &self,
        serial: u64,
        monitor: Option<&Monitor>,
        bitrate_kbps: u32,
        fps: u8,
        previous: &mut Option<usize>,
    ) -> Result<u64> {
        let head =
            head(self.display.as_deref(), self.authority.as_deref()).await?;
        let avc = consts::AVC_ENCODERS.iter().map(|encoder| {
            (
                SOURCE.as_slice(),
                Codec::Avc,
                RAW_VIDEO,
                AVC_INPUT,
                *encoder,
                AVC_PARSE,
            )
        });
        // WGC receives completed desktop frames asynchronously. DXGI polls
        // the duplication API at the capture tick and can reuse an old image.
        #[cfg(windows)]
        let avc = cfg!(target_arch = "x86_64")
            .then_some(consts::WGC_SOURCE)
            .into_iter()
            .chain(core::iter::once(SOURCE.as_slice()))
            .map(|source| {
                (
                    source,
                    Codec::Avc,
                    consts::D3D11_VIDEO,
                    &[][..],
                    consts::D3D11_ENCODE,
                    AVC_PARSE,
                )
            })
            .chain(avc);
        let vp8 = (
            SOURCE.as_slice(),
            Codec::Vp8,
            RAW_VIDEO,
            &[][..],
            VP8_ENCODE,
            &[][..],
        );
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        let avc = avc.chain([(
            SOURCE.as_slice(),
            Codec::Avc,
            consts::X264_VIDEO,
            &[][..],
            consts::X264_ENCODE,
            AVC_PARSE,
        )]);
        // With no hardware encoder on Windows x64, x264 sustains a higher
        // capture cadence than the Media Foundation software encoder.
        #[cfg(all(windows, target_arch = "x86_64"))]
        let avc = avc.chain([(
            SOURCE.as_slice(),
            Codec::Avc,
            RAW_VIDEO,
            AVC_INPUT,
            consts::MF_ENCODE,
            AVC_PARSE,
        )]);
        #[cfg(windows)]
        let avc = avc.chain([(
            consts::WGC_SOURCE,
            Codec::Avc,
            consts::X264_VIDEO,
            &[][..],
            consts::X264_ENCODE,
            AVC_PARSE,
        )]);
        let codecs = avc.chain([vp8]);
        #[cfg(windows)]
        let codecs = codecs.chain([(
            consts::WGC_SOURCE,
            Codec::Vp8,
            RAW_VIDEO,
            &[][..],
            VP8_ENCODE,
            &[][..],
        )]);
        let source_options = monitor.map(Monitor::source).unwrap_or_default();
        let resolution = monitor.and_then(Monitor::resolution);
        let mut result = Err(ErrorKind::Unsupported.into());
        let preferred = previous.take();
        let candidates = codecs.enumerate();
        let first = preferred.and_then(|index| candidates.clone().nth(index));
        let alternatives =
            candidates.filter(|(index, _)| Some(*index) != preferred);
        for (index, (source, codec, conversion, input, encoder, parser)) in
            first.into_iter().chain(alternatives)
        {
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            if encoder.contains(&"x264enc")
                && let Ok(process) = self
                    .start_tiles(&head, serial, monitor, fps, bitrate_kbps)
                    .await
            {
                *previous = Some(index);
                return Ok(process);
            }
            #[cfg(all(
                any(target_os = "linux", windows),
                target_arch = "x86_64"
            ))]
            let queued_x264 = fps >= 60 && conversion == consts::X264_VIDEO;
            #[cfg(all(
                any(target_os = "linux", windows),
                target_arch = "x86_64"
            ))]
            let conversion = if queued_x264 {
                consts::X264_VIDEO_HIGH_RATE
            } else {
                conversion
            };
            let encoder_args = encoder.iter().map(|&arg| {
                #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
                if queued_x264 && arg == "threads=2" {
                    return "threads=4";
                }
                arg
            });
            #[cfg(windows)]
            let gpu = conversion == consts::D3D11_VIDEO;
            #[cfg(not(windows))]
            let gpu = false;
            let (scaler, caps) = if gpu {
                ("d3d11scale", "video/x-raw(memory:D3D11Memory)")
            } else {
                ("videoscale", "video/x-raw")
            };
            let frame_rate = format!("{caps},framerate={fps}/1");
            let size = resolution.map(|Resolution { width, height }| {
                format!(
                    "caps={caps},width={width},height={height},pixel-aspect-ratio=1/1"
                )
            });
            let bitrate = match codec {
                Codec::Avc => format!("bitrate={bitrate_kbps}"),
                Codec::Vp8 => format!("target-bitrate={}", bitrate_kbps * 1000),
            };
            let scale = size.as_deref().into_iter().flat_map(|size| {
                [scaler, "add-borders=false", "!", "capsfilter", size, "!"]
            });
            let conversion_threads =
                (cfg!(all(target_os = "linux", target_arch = "aarch64"))
                    && matches!(codec, Codec::Vp8))
                .then_some(consts::ARM64_VP8_CONVERSION);
            // The software AVC path already separates conversion and
            // encoding. Other encoders need the same latest-frame handoff.
            let encode_queue = (!encoder.contains(&"x264enc"))
                .then_some(consts::VIDEO_ENCODE_QUEUE)
                .into_iter()
                .flatten()
                .copied();
            let elements = source
                .iter()
                .copied()
                .chain(source_options.iter().map(String::as_str))
                .chain(["!", frame_rate.as_str()])
                .chain(conversion.iter().copied())
                .chain(conversion_threads)
                .chain(["!"])
                .chain(scale)
                .chain(encode_queue)
                .chain(input.iter().copied())
                .chain(encoder_args)
                .chain([bitrate.as_str()])
                .chain(parser.iter().copied())
                .chain(VIDEO_MUX.iter().copied())
                .chain(SINK);
            let mut sequence = 0_u32;
            let frame = move |payload: &[u8]| {
                let order =
                    Order::Frame(serial, video(codec, sequence, payload));
                sequence = sequence.wrapping_add(1);
                Ok(order)
            };
            result = self
                .launch(
                    &head,
                    elements,
                    frame,
                    move || Order::Ended(serial),
                    Some(match codec {
                        Codec::Avc if encoder.contains(&"x264enc") => {
                            consts::X264_START
                        }
                        Codec::Avc => consts::AVC_START,
                        Codec::Vp8 => START,
                    }),
                )
                .await;
            if result.is_ok() {
                *previous = matches!(codec, Codec::Avc).then_some(index);
                break;
            }
        }
        result
    }

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    async fn start_tiles(
        &self,
        head: &[String],
        serial: u64,
        monitor: Option<&Monitor>,
        fps: u8,
        bitrate_kbps: u32,
    ) -> Result<u64> {
        let monitors;
        let monitor = match monitor {
            Some(monitor) => monitor,
            None => {
                monitors = monitor::list(
                    self.display.as_deref(),
                    self.authority.as_deref(),
                )
                .await?;
                let [monitor] = monitors.as_slice() else {
                    // The default capture of several displays is the whole
                    // root.
                    return Err(ErrorKind::Unsupported.into());
                };
                monitor
            }
        };
        let Resolution { width, height } =
            monitor.encoded_size().ok_or(ErrorKind::Unsupported)?;
        let mut encoder = vpx::Encoder::new(width, height, fps, bitrate_kbps)
            .ok_or(ErrorKind::Unsupported)?;
        let source = monitor.source();
        let rate = format!("video/x-raw,format=BGRx,framerate={fps}/1");
        let size = format!(
            "video/x-raw,format=BGRx,width={width},height={height},pixel-aspect-ratio=1/1"
        );
        let conversion = [
            "videoscale",
            "add-borders=false",
            "!",
            size.as_str(),
        ];
        let elements = SOURCE
            .iter()
            .copied()
            .chain(source.iter().map(String::as_str))
            .chain(["!", rate.as_str(), "!"])
            .chain(consts::VIDEO_ENCODE_QUEUE.iter().copied())
            .chain(conversion)
            .chain(VIDEO_MUX.iter().copied())
            .chain(SINK);
        let mut sequence = 0_u32;
        let frame = move |raw: &[u8]| {
            let payload = encoder.encode(raw).ok_or(ErrorKind::InvalidData)?;
            let order =
                Order::Frame(serial, video(Codec::Vp8, sequence, payload));
            sequence = sequence.wrapping_add(1);
            Ok(order)
        };
        self.launch(
            head,
            elements,
            frame,
            move || Order::Ended(serial),
            Some(consts::X264_START),
        )
        .await
    }

    // 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와
    // HTTP 프로토콜 상에서 통신하는 것을 원칙으로 한다."
    /// Starts the sound pipeline of the screen for the viewers who hear it,
    /// in the form of the capture pipeline: its source `SOUND_SOURCE`, each
    /// Opus packet one part, which the owner takes as `Sound` and then
    /// `Hushed`; a machine without a source of sound, or a pipeline that
    /// fails to start, answers none and leaves one line of the log.
    async fn hear(&self) -> Option<(u64, bool)> {
        let started = async {
            let head = sound_head().await?;
            let elements = SOUND_SOURCE.iter().chain(&SOUND_ENCODE);
            let elements = elements.chain(&SINK).copied();
            self.launch(
                &head,
                elements,
                |payload| Ok(sound(payload)),
                || Order::Hushed,
                None,
            )
            .await
        };
        match started.await {
            Ok(process) => Some((process, false)),
            Err(error) => {
                let line = format!("failed to start the sound: {error}");
                let _ = self.log.send(line).await;
                None
            }
        }
    }

    /// Starts one pipeline of `LAUNCH` with the head `head` of its line and
    /// the elements `elements`, its sink connected to a loopback listener of
    /// the owner, whose reading task hands the owner each part as `part`
    /// and then `ended`, as `start` tells.
    async fn launch<'a>(
        &self,
        head: &[String],
        elements: impl Iterator<Item = &'a str>,
        mut part: impl FnMut(&[u8]) -> Result<Order> + 'static,
        ended: impl FnOnce() -> Order + 'static,
        video_timeout: Option<core::time::Duration>,
    ) -> Result<u64> {
        let (listener, port) = listen().await?;
        let port = format!("{SINK_PORT}{port}");
        let mut arguments: Vec<_> = head.iter().map(String::as_str).collect();
        arguments.push(QUIET);
        for element in elements {
            arguments.push(element);
        }
        arguments.push(&port);
        if video_timeout.is_some() {
            arguments.extend(["sync=false", "async=false"]);
        }
        let process = spawn_pipeline(&arguments).await?;
        let ready = async {
            let stream = socket::accept(listener.as_raw_fd()).await?;
            let mut bytes = Vec::new();
            let first = if video_timeout.is_some() {
                let mut bounds = None;
                let (start, end) =
                    read_part(stream.as_raw_fd(), &mut bytes, &mut bounds)
                        .await?
                        .ok_or(ErrorKind::InvalidData)?;
                let first = part(&bytes[start..end])?;
                bytes.drain(..end);
                Some(first)
            } else {
                None
            };
            Ok((stream, bytes, first))
        };
        let accepted = {
            let deadline = time::sleep(video_timeout.unwrap_or(START));
            match select(pin!(ready), pin!(deadline)).await {
                Either::Left((result, _)) => result,
                Either::Right(_) => Err(ErrorKind::TimedOut.into()),
            }
        };
        drop(listener);
        let (stream, bytes, first) = match accepted {
            Ok(ready) => ready,
            Err(error) => {
                release(&mut Some((process, false))).await;
                return Err(error);
            }
        };
        let queue = self.queue.tx.detach();
        drop(spawn_local(read(stream, bytes, queue, first, part, ended)));
        Ok(process)
    }

    // 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와
    // HTTP 프로토콜 상에서 통신하는 것을 원칙으로 한다."
    /// Serves one viewer for the request `handle` once its WebSocket stands:
    /// the sending end of its new frame pipe goes to the owner on `queue`
    /// under the descriptor of its receiver, and each picture leaves as one
    /// binary message until the owner closes that end or the viewer leaves,
    /// while each message of the viewer is its input on the X display
    /// `display` with the Xauthority file `authority`; then the connection
    /// shuts down and the owner takes
    /// `Leave` ahead of the close of the receiver, the pipe draining until
    /// the owner takes it, so the owner waits on no viewer that leaves while
    /// its queue stands full of pictures. One eDMA read of the frame
    /// pipe and one send of the WebSocket stand in flight side by side, each
    /// made again once it ends, in the fused form of the futures of
    /// wasm-direct-core (`future.rs:64-68`), and the newest picture takes the
    /// place of one still unsent, so the pipe drains at once whatever the
    /// viewer reads and the owner waits on no viewer. Each answer of the
    /// clipboard leaves as one text message ahead of the next picture, the
    /// first ones naming the clipboard and the folder of the desktop of the
    /// user of the screen, which `folder` finds from `home`.
    async fn serve(
        handle: HttpHandle,
        queue: TypedTx<Option<Order>, RawFd>,
        settings: &DesktopSettings,
        monitor: Option<Monitor>,
        bitrate_kbps: u32,
        fps: u8,
    ) -> Result<HttpResponse> {
        let folder = folder(settings.home.as_deref()).await;
        // The default macOS capture is the main display. Its encoded pixels
        // still need conversion to the logical coordinates used by Quartz.
        #[cfg(target_os = "macos")]
        let primary = if monitor.is_none() {
            settings.monitors().await.ok().and_then(|monitors| {
                monitors.into_iter().find(Monitor::is_primary)
            })
        } else {
            None
        };
        let fd = handle.as_raw_fd();
        keep(fd, &SENDING)?;
        let mut socket = handle.upgrade_ws().await?;
        let Pipe2 { rx, tx } = pipe::pipe2(FRAMES).await?;
        let Pipe2 { rx: said, tx: say } = pipe::pipe2(FRAMES).await?;
        let id = rx.as_raw_fd();
        queue
            .send(Some(Order::Join(
                id,
                tx,
                monitor.clone(),
                bitrate_kbps,
                fps,
            )))
            .await?;
        let served = {
            let (frames, sender) = socket.split();
            let shown = async {
                let mut next = pin!(rx.next().fuse());
                let mut answer = pin!(said.next().fuse());
                let mut sent = pin!(Fuse::terminated());
                let mut newest: Option<Vec<u8>> = None;
                let mut sounds: VecDeque<Vec<u8>> = VecDeque::new();
                let ready = Vec::from(CLIPBOARD_READY_JSON);
                let mut answers = VecDeque::from([ready]);
                if let Some(path) = folder.as_deref() {
                    let folder =
                        Answer::Folder { path }.to_json_bytes().await?;
                    answers.push_back(folder);
                }
                if audible() {
                    answers.push_back(Vec::from(SOUND_READY_JSON));
                }
                loop {
                    if sent.is_terminated() {
                        if let Some(text) = answers.pop_front() {
                            let message = WebSocketFrame::new(TEXT, &text);
                            sent.set(sender.send(message).fuse());
                        } else if let Some(packet) = sounds.pop_front() {
                            let message = WebSocketFrame::new(BINARY, &packet);
                            sent.set(sender.send(message).fuse());
                        } else if let Some(frame) = newest.take() {
                            let message = WebSocketFrame::new(BINARY, &frame);
                            sent.set(sender.send(message).fuse());
                        }
                    }
                    let arrived = select(next.as_mut(), answer.as_mut());
                    // A readable frame pipe must not defer completion of an
                    // already finished send and cause the next frame to be
                    // replaced unnecessarily.
                    match select(sent.as_mut(), arrived).await {
                        Either::Right((Either::Left((Ok(frame), _)), _)) => {
                            next.set(rx.next().fuse());
                            if frame.first() == Some(&SOUND) {
                                if sounds.len() == SOUNDS {
                                    sounds.pop_front();
                                }
                                sounds.push_back(frame);
                            } else {
                                newest = Some(frame);
                            }
                        }
                        Either::Right((Either::Left((Err(error), _)), _))
                            if *error.kind() == ErrorKind::ConnectionReset =>
                        {
                            break Ok(());
                        }
                        Either::Right((Either::Left((Err(error), _)), _))
                        | Either::Left((Err(error), _)) => break Err(error),
                        Either::Right((Either::Right((text, _)), _)) => {
                            answer.set(said.next().fuse());
                            answers.push_back(text?);
                        }
                        Either::Left((Ok(()), _)) => {}
                    }
                }
            };
            // A message `HEAR` of the viewer turns the sound on or off at the
            // owner; every other message goes to `press`.
            let messages = frames.map(|frame| Vec::from(frame.bytes()));
            let messages = messages.then(move |message| async move {
                match *message.as_slice() {
                    [HEAR, on] => {
                        let _ =
                            queue.send(Some(Order::Hear(id, on != 0))).await;
                        None
                    }
                    _ => Some(message),
                }
            });
            let messages = messages.filter_map(future::ready);
            let input_monitor = monitor.as_ref();
            #[cfg(target_os = "macos")]
            let input_monitor = input_monitor.or(primary.as_ref());
            let pressed = press(
                messages,
                settings.display.as_deref(),
                settings.authority.as_deref(),
                &say,
                input_monitor,
            );
            // Check ready input before draining another burst of video.
            match select(pin!(pressed), pin!(shown)).await {
                Either::Left((pressed, _)) => pressed,
                Either::Right((shown, _)) => shown,
            }
        };
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
        // 끊기지 않게 하는 것을 포함한다."
        // The end of the connection leaves at once, while the network of the
        // account stands at the stop of the owner, so a viewer relayed by
        // another controller connects to the successor of this one at once
        // (DataPond-VM at release 514: zero FIN reached data-pond-ubuntu
        // ahead of the end of the network, and the view waited out `SILENT`
        // there); a viewer that left first answers its own fault, which
        // changes nothing.
        let _ = socket::shutdown(fd).await;
        let leave = queue.send(Some(Order::Leave(id)));
        let drained = async { while rx.next().await.is_ok() {} };
        let left = match select(pin!(leave), pin!(drained)).await {
            Either::Left((left, _)) => left,
            Either::Right((_, leave)) => leave.await,
        };
        let closed = rx.close().await;
        let answered = said.close().await.and(say.close().await);
        let response = socket.close().await;
        served.and(left).and(closed).and(answered).and(response)
    }

    // 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와
    // HTTP 프로토콜 상에서 통신하는 것을 원칙으로 한다."
    /// Serves one viewer of the remote desktop of the machine of the key at
    /// the end of the path of `handle`: the connection to its HTTP owner at
    /// `peer` of the key upgrades to its remote desktop, and once the
    /// WebSocket of the viewer stands each byte of that connection reaches
    /// the viewer as it came, so each binary message of wasm-direct-http
    /// arrives whole, and each message of the viewer reaches that machine as
    /// one binary message, until that machine ends the connection or the
    /// viewer leaves; a key without an address answers 404, a machine whose
    /// HTTP owner upgrades nothing within `WAIT`, measured by the sleep of
    /// the eDMA runtime, 504 through `TimedOut`, so a silent machine holds
    /// no stop of the HTTP owner, and a connection or an upgrade that fails
    /// answers the status of its error.
    async fn view(
        handle: HttpHandle,
        peer: fn(&str) -> Option<SocketAddr>,
    ) -> Result<HttpResponse> {
        let mut path =
            handle.path().trim_start_matches("/v1/desktop/").split('/');
        let address = path.next().and_then(peer);
        let monitor = match path.nth(1).map(str::parse::<u32>).transpose() {
            Ok(monitor) => monitor,
            Err(_) => {
                return Http::fault(handle, ErrorKind::NotFound.into()).await;
            }
        };
        let options = match StreamOptions::from_query(
            handle.query_str(),
            monitor.is_some(),
        ) {
            Ok(options) => options,
            Err(error) => return Http::fault(handle, error).await,
        };
        let fd = handle.as_raw_fd();
        if let Err(error) = keep(fd, &SENDING) {
            return Http::fault(handle, error).await;
        }
        let remote = match address {
            Some(address) => {
                let slept = time::sleep(WAIT);
                match select(
                    pin!(upgrade(address, monitor, options)),
                    pin!(slept),
                )
                .await
                {
                    Either::Left((upgraded, _)) => upgraded,
                    Either::Right(_) => Err(ErrorKind::TimedOut.into()),
                }
            }
            None => Err(ErrorKind::NotFound.into()),
        };
        let remote = match remote {
            Ok(remote) => remote,
            Err(error) => return Http::fault(handle, error).await,
        };
        let mut socket = match handle.upgrade_ws().await {
            Ok(socket) => socket,
            Err(error) => return remote.close().await.and(Err(error)),
        };
        let viewed = {
            let (frames, _) = socket.split();
            let mut frames = pin!(frames);
            let to = remote.as_raw_fd();
            let sent = async {
                while let Some(frame) = frames.next().await {
                    WebSocketFrame::new(BINARY, &frame.bytes())
                        .send(to)
                        .await?;
                }
                Ok(())
            };
            let carried = carry(to, fd);
            match select(pin!(sent), pin!(carried)).await {
                Either::Left((sent, _)) => sent,
                Either::Right((carried, _)) => carried,
            }
        };
        let closed = remote.close().await;
        let response = socket.close().await;
        viewed.and(closed).and(response)
    }
}

/// Connects to the HTTP owner at `address`, its connection probed through
/// `keep`, and upgrades the connection to
/// its remote desktop, in the form of `Link::open` of wasm-direct-fs-driver
/// (`link/mod.rs:43-65`): an answer other than the 101 of wasm-direct-http
/// answers `InvalidData`, a status line outside `HTTP/1.1 101` as soon as
/// its first `STATUS` bytes arrive, and every failure after the connect
/// answers after the connection closes.
async fn upgrade(
    address: SocketAddr,
    monitor: Option<u32>,
    options: StreamOptions,
) -> Result<OwnedFd> {
    let remote = socket::connect_tcp(address).await?;
    let fd = remote.as_raw_fd();
    if let Err(error) = keep(fd, &KEEPALIVE) {
        return remote.close().await.and(Err(error));
    }
    if let Err(error) = keep(fd, &[consts::NO_DELAY]) {
        return remote.close().await.and(Err(error));
    }
    let mut upgraded = [0; UPGRADED.len()];
    let (status, rest) = upgraded.split_at_mut(STATUS);
    let upgrade = async {
        let handshake = if monitor.is_none()
            && options == StreamOptions::default()
        {
            None
        } else {
            use core::fmt::Write as _;
            let mut path = match monitor {
                Some(id) => format!("GET /v1/desktop/monitors/{id}"),
                None => String::from("GET /v1/desktop"),
            };
            if let Some(Resolution { width, height }) = options.resolution {
                let _ = write!(path, "?resolution={width}x{height}");
            }
            if let Some(rate) = options.bitrate_kbps {
                let separator = if options.resolution.is_some() {
                    '&'
                } else {
                    '?'
                };
                let _ = write!(path, "{separator}bitrateKbps={rate}");
            }
            if let Some(fps) = options.fps {
                let separator = if options.resolution.is_some()
                    || options.bitrate_kbps.is_some()
                {
                    '&'
                } else {
                    '?'
                };
                let _ = write!(path, "{separator}fps={fps}");
            }
            let mut request = path.into_bytes();
            request.extend_from_slice(&HANDSHAKE[b"GET /v1/desktop".len()..]);
            Some(request)
        };
        socket::send_exact(handshake.as_deref().unwrap_or(HANDSHAKE), fd)
            .await?;
        socket::recv_buf_exact(fd, status).await?;
        if *status == UPGRADED[..STATUS] {
            socket::recv_buf_exact(fd, rest).await
        } else {
            Ok(())
        }
    };
    match upgrade.await {
        Ok(()) if upgraded == UPGRADED => Ok(remote),
        Ok(()) => {
            let closed = remote.close().await;
            closed.and(Err(ErrorKind::InvalidData.into()))
        }
        Err(error) => remote.close().await.and(Err(error)),
    }
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
/// Sets each option of `options` on the connection `fd`, in the form of the
/// `SO_NOSIGPIPE` of the tap of macOS (`tap/mod.rs:227-238`): `KEEPALIVE`
/// on the connection to the screen of another machine, so a controller of
/// that machine that ends behind the network of the account ends the view
/// within seconds, and `SENDING` on the connection of a viewer; an option
/// the system leaves unset answers the error of the system.
fn keep(fd: RawFd, options: &[(i32, i32, i32)]) -> Result<()> {
    for &(level, option, value) in options {
        // SAFETY: `value` holds the `int` the option takes and lives through
        // the call.
        let set = cfg_select! {
            windows => unsafe {
                let length =
                    i32::try_from(size_of::<i32>()).unwrap_or(i32::MAX);
                let socket = fd.cast_unsigned().to_usize();
                setsockopt(
                    socket,
                    level,
                    option,
                    (&raw const value).cast(),
                    length,
                )
            },
            _ => unsafe {
                let length =
                    u32::try_from(size_of::<i32>()).unwrap_or(u32::MAX);
                setsockopt(fd, level, option, (&raw const value).cast(), length)
            },
        };
        if set < 0 {
            return Err(Error::last_os_error());
        }
    }
    Ok(())
}

/// Carries each byte the connection `from` reads to the connection `to`
/// through the eDMA socket works until `from` ends its stream, or answers
/// `TimedOut` once `from` stays silent for `SILENT`, holding back a closing
/// frame at the end of the bytes read until more bytes follow, so the
/// closing frame that ends the stream of `from` stays behind and the viewer
/// takes the one of its own connection alone (RFC 6455 clause 5.5.1).
async fn carry(from: RawFd, to: RawFd) -> Result<()> {
    let mut bytes = Vec::<u8>::new();
    loop {
        // Forward available bytes even when a video frame is smaller than
        // CHUNK. A full read batches several frames on a live connection.
        let read = socket::recv(from, &mut bytes, CHUNK, true);
        let read = match select(pin!(read), pin!(time::sleep(SILENT))).await {
            Either::Left((read, _)) => read?,
            Either::Right(_) => return Err(ErrorKind::TimedOut.into()),
        };
        if read == 0 {
            return Ok(());
        }
        let held = if bytes.ends_with(&CLOSING) {
            CLOSING.len()
        } else {
            0
        };
        let sent = bytes.len().saturating_sub(held);
        socket::send_exact(&bytes[..sent], to).await?;
        bytes.drain(..sent);
    }
}

// 교시: "원격 데스크톱에서 클립보드는 항상 동기화되어야 하므로"
/// Takes the clipboard message `message` of a viewer through `board` and
/// sends its answer on `answers`: the text of the clipboard for
/// `CLIPBOARD_GET`, nothing while the clipboard holds no text, the mark of
/// the set for `CLIPBOARD_SET`, and the operation of a failure of the
/// clipboard, which leaves the session of the viewer standing.
async fn clip(
    board: &mut Board,
    message: &[u8],
    answers: &TypedTx<Vec<u8>>,
) -> Result<()> {
    let answer = match message.split_first() {
        Some((&CLIPBOARD_GET, _)) => match board.get().await {
            Ok(Some(text)) => {
                Answer::Clipboard { text: &text }.to_json_bytes().await?
            }
            Ok(None) => return Ok(()),
            Err(_) => Vec::from(CLIPBOARD_GET_ERROR_JSON),
        },
        Some((_, text)) => {
            let set = match str::from_utf8(text) {
                Ok(text) => board.set(text).await,
                Err(_) => Err(ErrorKind::InvalidData.into()),
            };
            Vec::from(match set {
                Ok(()) => CLIPBOARD_SET_JSON,
                Err(_) => CLIPBOARD_SET_ERROR_JSON,
            })
        }
        None => return Ok(()),
    };
    answers.send(answer).await
}

cfg_select! {
    target_os = "linux" => {
        // 교시: "파일 또한 드래그 앤 드롭으로 업로드할 수 있어야 하며"
        /// The folder of the desktop of the user of the active session of
        /// systemd-logind that names an X display (`SESSIONS`): the folder
        /// `XDG_DESKTOP_DIR` of the file of its folders (`DIRS`) in its home
        /// of `PASSWD`, else `DESKTOP` in that home; none without such a
        /// session.
        async fn folder(_: Option<&str>) -> Option<String> {
            let (user, _) = session().await?;
            home(user).await
        }

        /// The user and the number of the user of the active session of
        /// systemd-logind that names an X display (`SESSIONS`), none without
        /// one.
        async fn session() -> Option<(String, String)> {
            let sessions = PathBuf::try_from(SESSIONS).ok()?;
            let entries = fs_stream::listdir(&sessions).await.ok()?;
            let entries: Vec<_> = entries.try_collect().await.ok()?;
            for entry in &entries {
                let name = entry.name().unwrap_or_default().to_string_lossy();
                let Some(session) = text(sessions.join(&name)).await else {
                    continue;
                };
                let (mut active, mut shown) = (false, false);
                let (mut user, mut uid) = (None, None);
                for line in session.lines() {
                    active |= line == ACTIVE;
                    shown |= line.starts_with(DISPLAY_SET);
                    user = user.or_else(|| line.strip_prefix(USER_SET));
                    uid = uid.or_else(|| line.strip_prefix(UID_SET));
                    if active && shown && user.is_some() && uid.is_some() {
                        break;
                    }
                }
                if active && shown {
                    return user.zip(uid).map(|(user, uid)| {
                        (String::from(user), String::from(uid))
                    });
                }
            }
            None
        }

        // 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬
        // 컨트롤러와 HTTP 프로토콜 상에서 통신하는 것을 원칙으로 한다."
        /// The head of the line of a sound pipeline through `LAUNCH`: the
        /// sound server of the user of the active session of the screen in
        /// the environment of `PROGRAM`; a machine without such a session
        /// answers `NotFound`.
        async fn sound_head() -> Result<Vec<String>> {
            let (_, number) = session().await.ok_or(ErrorKind::NotFound)?;
            let server = format!("{PULSE_SET}{number}{PULSE_TAIL}");
            Ok(Vec::from([server, String::from(PROGRAM)]))
        }

        /// The folder of the desktop of the account `user` in its home of
        /// `PASSWD`, through the file of its folders when it names one.
        async fn home(user: String) -> Option<String> {
            let accounts = text(PathBuf::try_from(PASSWD).ok()?).await?;
            let home = accounts.lines().find_map(|line| {
                let mut fields = line.split(PASSWD_FIELD);
                let name = fields.next()?;
                let home = fields.nth(PASSWD_HOME - 1)?;
                (name == user).then(|| String::from(home))
            })?;
            let dirs =
                PathBuf::try_from(format!("{home}{SEPARATOR}{DIRS}")).ok()?;
            let named = text(dirs).await.and_then(|dirs| {
                let line = dirs.lines().find_map(|line| {
                    line.strip_prefix(DESKTOP_DIR)?.strip_suffix('"')
                })?;
                Some(line.replace(HOME_MARK, &home))
            });
            Some(named.unwrap_or_else(|| format!("{home}{SEPARATOR}{DESKTOP}")))
        }

        /// The text of the file `path` in one eDMA read, none when it stands
        /// absent or unread.
        async fn text(path: PathBuf) -> Option<String> {
            let bytes = fs::read(&path).await.ok()?;
            Some(String::from_utf8_lossy(&bytes).into_owned())
        }
    }
    windows => {
        // 교시: "파일 또한 드래그 앤 드롭으로 업로드할 수 있어야 하며"
        /// The known folder of the desktop of the user the controller runs
        /// as, wherever the shell moved it, else the folder `DESKTOP` in its
        /// profile `home`.
        async fn folder(home: Option<&str>) -> Option<String> {
            known_folder(&FOLDERID_DESKTOP).or_else(|| {
                home.map(|home| format!("{home}{SEPARATOR}{DESKTOP}"))
            })
        }

        fn known_folder(id: &crate::os::windows::Guid) -> Option<String> {
            let mut path = ptr::null_mut();
            let none = ptr::null_mut();
            // SAFETY: the path lands in `path`, a string of the task
            // allocator with its NUL, freed once below.
            let found = unsafe { SHGetKnownFolderPath(id, 0, none, &mut path) };
            let known = (found == 0 && !path.is_null()).then(|| {
                // SAFETY: `path` holds UTF-16 units up to its NUL.
                let units = unsafe {
                    let count = (0..).take_while(|at| *path.add(*at) != 0);
                    slice::from_raw_parts(path, count.count())
                };
                String::from_utf16_lossy(units)
            });
            // SAFETY: the task allocator owns `path`, null or not.
            unsafe { CoTaskMemFree(path.cast()) };
            known
        }
    }
    _ => {
        // 교시: "파일 또한 드래그 앤 드롭으로 업로드할 수 있어야 하며"
        /// The folder `DESKTOP` in the home of the console user, the user
        /// of the screen the controller serves as root, else of the user the
        /// controller runs as: `pw_dir` of its record of Directory Services,
        /// else `home`.
        async fn folder(home: Option<&str>) -> Option<String> {
            // SAFETY: the dynamic store answers a string this code releases
            // or null; getpwuid answers a record of the C library or null;
            // its `pw_dir` names a C string while the record stands, and the
            // text is copied before the next call.
            let recorded = unsafe {
                let (mut user, mut group) = (0, 0);
                let null = ptr::null();
                let name =
                    SCDynamicStoreCopyConsoleUser(null, &mut user, &mut group);
                let user = match name.is_null() {
                    true => getuid(),
                    false => {
                        CFRelease(name);
                        user
                    }
                };
                let record = getpwuid(user);
                match record.is_null() {
                    true => None,
                    false => {
                        let field = record.add(PW_DIR).cast::<*const c_char>();
                        let text = field.read_unaligned();
                        (!text.is_null()).then(|| CStr::from_ptr(text))
                    }
                }
            };
            let recorded = recorded.and_then(|text| text.to_str().ok());
            let home = recorded.or(home)?;
            Some(format!("{home}{SEPARATOR}{DESKTOP}"))
        }
    }
}

cfg_select! {
    target_os = "linux" => {
        // 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든
        // 제어가 즉각 가능하게 한다."
        /// Takes each message of `messages` as the input of a viewer on the
        /// X display `display` with the Xauthority file `authority`, through
        /// one connection opened at the first message and closed at the end
        /// of the messages or at the first failure, which it answers, or as
        /// a message of its clipboard, answered on `answers`; a viewer
        /// without messages opens nothing, and a screen absent from `screen`
        /// answers `NotFound`.
        async fn press(
            messages: impl Stream<Item = Vec<u8>>,
            display: Option<&str>,
            authority: Option<&str>,
            answers: &TypedTx<Vec<u8>>,
            monitor: Option<&Monitor>,
        ) -> Result<()> {
            let mut messages = pin!(messages);
            let Some(mut message) = messages.next().await else {
                return Ok(());
            };
            let (display, authority) = screen(display, authority).await?;
            let input = Input::open(&display, authority.as_deref()).await?;
            let mut board = Board {
                display,
                authority,
                reader: None,
            };
            let applied = loop {
                let applied = match message.first() {
                    Some(&(CLIPBOARD_GET | CLIPBOARD_SET)) => {
                        clip(&mut board, &message, answers).await
                    }
                    _ => input.apply(&message, monitor).await,
                };
                if applied.is_err() {
                    break applied;
                }
                match messages.next().await {
                    Some(next) => message = next,
                    None => break Ok(()),
                }
            };
            board.close().await;
            applied.and(input.close().await)
        }

        // 교시: "물론 로컬 컨트롤러가 있으면 이를 항상 우선한다."
        /// Drops the files of `paths` on the window of the screen of the X
        /// display `display` with the Xauthority file `authority` at its
        /// point (`x`, `y`) through the XDND offer of wasm-direct-x11, their
        /// URIs of the scheme `file` in a `text/uri-list` (RFC 2483 clause
        /// 5); a window that takes none answers `InvalidData`.
        async fn drop_files(
            display: Option<&str>,
            authority: Option<&str>,
            paths: &[String],
            x: i32,
            y: i32,
        ) -> Result<()> {
            let (display, authority) = screen(display, authority).await?;
            let display = Some(display.as_str());
            let display = Display::discover(display, authority.as_deref());
            let display = display.await?.ok_or(ErrorKind::NotFound)?;
            use core::fmt::Write as _;

            let mut uris = String::new();
            for path in paths {
                uris.push_str(URI_FILE);
                for byte in path.bytes() {
                    // Each escape writes into `uris` in place, with no string
                    // of its own.
                    match byte.is_ascii_alphanumeric()
                        || URI_KEEP.contains(&byte)
                    {
                        true => uris.push(char::from(byte)),
                        false => {
                            let _ = write!(uris, "%{byte:02X}");
                        }
                    }
                }
                uris.push_str(URI_END);
            }
            drag::files(&display, uris.as_bytes(), x, y).await
        }

        // 교시: "원격 데스크톱에서 클립보드는 항상 동기화되어야 하므로"
        /// The clipboard of the X display of a viewer through the clipboard
        /// of wasm-direct-x11: one connection for its reads, opened at the
        /// first read, and for each set a connection of its own whose task
        /// keeps the selection until another client takes it, so the text
        /// stays after the viewer leaves (ICCCM section 2.1).
        struct Board {
            display: String,
            authority: Option<String>,
            reader: Option<Clipboard>,
        }

        impl Board {
            /// Opens one connection of the clipboard of the display.
            async fn open(&self) -> Result<Clipboard> {
                let authority = self.authority.as_deref();
                let display = Some(self.display.as_str());
                let display = Display::discover(display, authority);
                let display = display.await?.ok_or(ErrorKind::NotFound)?;
                Clipboard::open(&display).await
            }

            /// Answers the text of the clipboard of the first target of
            /// `TEXTS` its owner offers, none without an owner or a text; a
            /// read that fails closes its connection, so the next read opens
            /// another.
            async fn get(&mut self) -> Result<Option<String>> {
                let reader = match self.reader.take() {
                    Some(reader) => reader,
                    None => self.open().await?,
                };
                let reader = self.reader.insert(reader);
                match reader.read(&TEXTS).await {
                    Ok(read) => Ok(read.map(|(_, bytes)| {
                        String::from_utf8_lossy(&bytes).into_owned()
                    })),
                    Err(error) => {
                        if let Some(reader) = self.reader.take() {
                            reader.close().await;
                        }
                        Err(error)
                    }
                }
            }

            /// Takes the selection of the clipboard with `text` as each
            /// target of `TARGETS` on a connection of its own, whose task
            /// answers each request of another client while it holds the
            /// selection and then closes.
            async fn set(&mut self, text: &str) -> Result<()> {
                let mut owner = self.open().await?;
                let formats = TARGETS.map(|target| (target, text.as_bytes()));
                if let Err(error) = owner.write(&formats).await {
                    owner.close().await;
                    return Err(error);
                }
                drop(spawn_local(async move {
                    while owner.serving() {
                        let waited = owner.wait().await;
                        if waited.is_err() || owner.dispatch().await.is_err() {
                            break;
                        }
                    }
                    owner.close().await;
                }));
                Ok(())
            }

            /// Closes the connection of the reads.
            async fn close(self) {
                if let Some(reader) = self.reader {
                    reader.close().await;
                }
            }
        }
    }
    windows => {
        // 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든
        // 제어가 즉각 가능하게 한다."
        /// Takes each message of `messages` as the input of a viewer on the
        /// desktop of the signed-in user, or as a message of its clipboard
        /// answered on `answers`, and answers the first failure.
        async fn press(
            messages: impl Stream<Item = Vec<u8>>,
            _: Option<&str>,
            _: Option<&str>,
            answers: &TypedTx<Vec<u8>>,
            monitor: Option<&Monitor>,
        ) -> Result<()> {
            let mut messages = pin!(messages);
            let mut board = Board;
            while let Some(message) = messages.next().await {
                match message.first() {
                    Some(&(CLIPBOARD_GET | CLIPBOARD_SET)) => {
                        clip(&mut board, &message, answers).await?
                    }
                    _ => inject(&message, monitor)?,
                }
            }
            Ok(())
        }

        /// Drops files on the screen: `Unsupported` on Windows, where the
        /// viewer drags its files out as downloads.
        async fn drop_files(
            _: Option<&str>,
            _: Option<&str>,
            _: &[String],
            _: i32,
            _: i32,
        ) -> Result<()> {
            Err(ErrorKind::Unsupported.into())
        }

        // 교시: "원격 데스크톱에서 클립보드는 항상 동기화되어야 하므로"
        /// The clipboard of the window station of the signed-in user, its
        /// text in UTF-16 (CF_UNICODETEXT), opened for each operation alone.
        struct Board;

        impl Board {
            /// Answers the text of the clipboard, none without a text, and
            /// `PermissionDenied` while another task holds the clipboard.
            async fn get(&mut self) -> Result<Option<String>> {
                // SAFETY: a null owner opens the clipboard for this task.
                if unsafe { OpenClipboard(ptr::null_mut()) } == 0 {
                    return Err(ErrorKind::PermissionDenied.into());
                }
                // SAFETY: the clipboard stands open; its block stays locked
                // from GlobalLock to GlobalUnlock and holds GlobalSize bytes.
                let text = unsafe {
                    let memory = GetClipboardData(CF_UNICODETEXT);
                    let units = match memory.is_null() {
                        true => ptr::null_mut(),
                        false => GlobalLock(memory).cast::<u16>(),
                    };
                    match units.is_null() {
                        true => None,
                        false => {
                            let count = GlobalSize(memory) / size_of::<u16>();
                            let units = slice::from_raw_parts(units, count);
                            let end = units.iter().position(|unit| *unit == 0);
                            let end = end.unwrap_or(count);
                            let text = String::from_utf16_lossy(&units[..end]);
                            GlobalUnlock(memory);
                            Some(text)
                        }
                    }
                };
                // SAFETY: the clipboard stands open.
                unsafe { CloseClipboard() };
                Ok(text)
            }

            /// Hands `text` to the clipboard in a global memory block that
            /// the clipboard owns from then on; a block it leaves goes free.
            async fn set(&mut self, text: &str) -> Result<()> {
                let units: Vec<u16> = text.encode_utf16().chain([0]).collect();
                let bytes = units.len() * size_of::<u16>();
                // SAFETY: GlobalAlloc takes its flags and size alone.
                let memory = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes) };
                if memory.is_null() {
                    return Err(ErrorKind::OutOfMemory.into());
                }
                // SAFETY: `memory` holds `bytes` bytes while locked; a null
                // owner opens the clipboard for this task, and the block
                // belongs to the clipboard once SetClipboardData takes it.
                let set = unsafe {
                    let target = GlobalLock(memory).cast::<u16>();
                    if !target.is_null() {
                        ptr::copy_nonoverlapping(
                            units.as_ptr(),
                            target,
                            units.len(),
                        );
                        GlobalUnlock(memory);
                    }
                    let set = !target.is_null()
                        && OpenClipboard(ptr::null_mut()) != 0
                        && {
                            let emptied = EmptyClipboard() != 0;
                            let set = emptied
                                && !SetClipboardData(CF_UNICODETEXT, memory)
                                    .is_null();
                            CloseClipboard();
                            set
                        };
                    if !set {
                        GlobalFree(memory);
                    }
                    set
                };
                match set {
                    true => Ok(()),
                    false => Err(ErrorKind::PermissionDenied.into()),
                }
            }
        }

        /// Hands the message `message` of a viewer to the input stream of
        /// the desktop: the pointer through SetCursorPos at its point of the
        /// picture, a button or a key through one SendInput, a key by its
        /// scan code of set 1; the release of a notch of the wheel holds no
        /// input; button 0, a button past `WHEEL_DOWN`, a key code outside
        /// `PLAIN` and `EXTENDED` and a message of another kind or length
        /// answer `InvalidData`, and an input the system holds back, such as
        /// one toward a window of a higher integrity, `PermissionDenied`.
        fn inject(message: &[u8], monitor: Option<&Monitor>) -> Result<()> {
            let input = match *message {
                [POINTER, x_high, x_low, y_high, y_low] => {
                    let (x, y) = Monitor::position(
                        monitor,
                        [x_high, x_low],
                        [y_high, y_low],
                    );
                    // SAFETY: SetCursorPos takes two integers alone.
                    let place = || unsafe { SetCursorPos(x, y) };
                    let moved = monitor::physical_coordinates(place);
                    return if moved == 0 {
                        Err(ErrorKind::PermissionDenied.into())
                    } else {
                        Ok(())
                    };
                }
                [BUTTON, WHEEL_UP | WHEEL_DOWN, 0] => return Ok(()),
                [BUTTON, button, pressed] => {
                    let (data, flags) = match button {
                        WHEEL_UP => (WHEEL_DELTA, MOUSEEVENTF_WHEEL),
                        WHEEL_DOWN => (-WHEEL_DELTA, MOUSEEVENTF_WHEEL),
                        _ => {
                            let index = usize::from(button).checked_sub(1);
                            let pair = index.and_then(|at| BUTTONS.get(at));
                            let (down, up) =
                                pair.ok_or(ErrorKind::InvalidData)?;
                            (0, if pressed == 0 { *up } else { *down })
                        }
                    };
                    let mouse = MouseInput {
                        dx: 0,
                        dy: 0,
                        data,
                        flags,
                        time: 0,
                        extra: 0,
                    };
                    Input {
                        kind: INPUT_MOUSE,
                        event: Event { mouse },
                    }
                }
                [KEY, code, pressed] => {
                    let scan = match code {
                        1..=PLAIN => Some((code.into(), 0)),
                        _ => EXTENDED
                            .iter()
                            .find(|(key, _)| *key == code)
                            .map(|(_, scan)| (*scan, KEYEVENTF_EXTENDEDKEY)),
                    };
                    let (scan, extended) =
                        scan.ok_or(ErrorKind::InvalidData)?;
                    let up = if pressed == 0 { KEYEVENTF_KEYUP } else { 0 };
                    let flags = KEYEVENTF_SCANCODE | extended | up;
                    let key = KeyInput {
                        key: 0,
                        scan,
                        flags,
                        time: 0,
                        extra: 0,
                    };
                    Input {
                        kind: INPUT_KEYBOARD,
                        event: Event { key },
                    }
                }
                _ => return Err(ErrorKind::InvalidData.into()),
            };
            let size = i32::try_from(size_of::<Input>()).unwrap_or(i32::MAX);
            // SAFETY: `input` stands through the call as one input of `size`
            // bytes.
            let sent = unsafe { SendInput(1, &input, size) };
            if sent == 1 {
                Ok(())
            } else {
                Err(ErrorKind::PermissionDenied.into())
            }
        }
    }
    target_os = "macos" => {
        // 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든
        // 제어가 즉각 가능하게 한다."
        /// Takes each message of `messages` as the input of a viewer on the
        /// session of the console user through the events of Quartz posted
        /// at the tap of the human interface devices, or as a message of its
        /// clipboard answered on `answers`, and answers the first failure.
        async fn press(
            messages: impl Stream<Item = Vec<u8>>,
            _: Option<&str>,
            _: Option<&str>,
            answers: &TypedTx<Vec<u8>>,
            monitor: Option<&Monitor>,
        ) -> Result<()> {
            let mut messages = pin!(messages);
            let point = Point { x: 0.0, y: 0.0 };
            let mut hand = Hand {
                point,
                held: 0,
                flags: 0,
            };
            let mut board = Board;
            while let Some(message) = messages.next().await {
                match message.first() {
                    Some(&(CLIPBOARD_GET | CLIPBOARD_SET)) => {
                        clip(&mut board, &message, answers).await?
                    }
                    _ => hand.post(&message, monitor)?,
                }
            }
            Ok(())
        }

        /// Drops files on the screen: `Unsupported` on macOS, where the
        /// viewer drags its files out as downloads.
        async fn drop_files(
            _: Option<&str>,
            _: Option<&str>,
            _: &[String],
            _: i32,
            _: i32,
        ) -> Result<()> {
            Err(ErrorKind::Unsupported.into())
        }

        // 교시: "사용자는 컨트롤러를 설치하는 것으로, 해당 PC 의 모든 권한을
        // 제공하는 것에 동의한 것이다."
        /// Has replayd skip the approval it asks the console user for at
        /// each capture whose binary path it cannot resolve, the capture of
        /// the controller as root in the session of that user, whose
        /// unanswered approvals stall every later capture: the managed
        /// application access preference `MANAGED_ACCESS` takes `BYPASS_KEY`
        /// true through `PLUTIL` when it holds that key apart from true, and
        /// `PKILL` ends replayd and the notification center, which read it at
        /// their start, so launchd starts them again on demand.
        async fn bypass() -> Result<()> {
            let held = fs::read(&PathBuf::try_from(MANAGED_ACCESS)?).await;
            if held.as_deref().is_ok_and(bypassed) {
                return Ok(());
            }
            if held.is_err() {
                mkdir(&PathBuf::try_from(MANAGED)?, MANAGED_MODE, true).await?;
                if tool(PLUTIL, &MANAGED_CREATE).await? != 0 {
                    return Err(ErrorKind::InvalidData.into());
                }
            }
            if tool(PLUTIL, &BYPASS).await? != 0 {
                return Err(ErrorKind::InvalidData.into());
            }
            match tool(PKILL, &REREAD).await? {
                0 | UNMATCHED => Ok(()),
                _ => Err(ErrorKind::InvalidData.into()),
            }
        }

        /// Whether the XML form `held` of `MANAGED_ACCESS` holds `BYPASS_KEY`
        /// true.
        fn bypassed(held: &[u8]) -> bool {
            let key = BYPASS_KEY.as_bytes();
            let at = held.windows(key.len()).position(|name| name == key);
            at.and_then(|at| held.get(at + key.len()..))
                .and_then(|rest| rest.strip_prefix(KEY_END))
                .is_some_and(|rest| rest.trim_ascii_start().starts_with(TRUE))
        }

        /// Runs `program` with `arguments` through the eDMA process start of
        /// wasm-direct-core, its standard streams closed, and answers its
        /// status; a run past `PREFERENCE_WAIT` ends first.
        async fn tool(program: &str, arguments: &[&str]) -> Result<i32> {
            let id =
                process::spawn(program, arguments, WORKING, CLOSED, CLOSED);
            let id = id.await?;
            let waited = process::wait(id, PREFERENCE_WAIT).await;
            if waited.is_err() {
                process::terminate(id).await?;
            }
            process::release(id).await?;
            waited
        }

        // 교시: "원격 데스크톱에서 클립보드는 항상 동기화되어야 하므로"
        /// The general pasteboard of the session of the console user, its
        /// text in the flavor `PLAIN_TEXT` of its first item, reached through
        /// the Pasteboard Manager for each operation alone.
        struct Board;

        /// An object of CoreFoundation the calling code made or copied,
        /// released once at its drop.
        struct Held(*const c_void);

        impl Held {
            /// Holds `object`, or answers `PermissionDenied` for null.
            fn new(object: *const c_void) -> Result<Self> {
                match object.is_null() {
                    true => Err(ErrorKind::PermissionDenied.into()),
                    false => Ok(Self(object)),
                }
            }
        }

        impl Drop for Held {
            fn drop(&mut self) {
                // SAFETY: the object came from a make or a copy and is
                // released once.
                unsafe { CFRelease(self.0) };
            }
        }

        impl Board {
            /// Opens the general pasteboard, brought up to its server, and the
            /// name of the flavor `PLAIN_TEXT`.
            fn open() -> Result<(Held, Held)> {
                let null = ptr::null();
                // SAFETY: each name is a C string of UTF-8.
                let (name, flavor) = unsafe {
                    let name = CFStringCreateWithCString(
                        null,
                        PASTEBOARD.as_ptr(),
                        UTF8,
                    );
                    let flavor = CFStringCreateWithCString(
                        null,
                        PLAIN_TEXT.as_ptr(),
                        UTF8,
                    );
                    (Held::new(name), Held::new(flavor))
                };
                let (name, flavor) = (name?, flavor?);
                let mut board = ptr::null();
                // SAFETY: `name` names a string; the pasteboard lands in
                // `board`.
                if unsafe { PasteboardCreate(name.0, &mut board) } != 0 {
                    return Err(ErrorKind::PermissionDenied.into());
                }
                let board = Held::new(board)?;
                // SAFETY: `board` names the pasteboard just opened.
                unsafe { PasteboardSynchronize(board.0) };
                Ok((board, flavor))
            }

            /// Answers the text of the first item of the pasteboard, none
            /// without an item or a text in the flavor `PLAIN_TEXT`.
            async fn get(&mut self) -> Result<Option<String>> {
                let (board, flavor) = Self::open()?;
                let mut item = ptr::null();
                // SAFETY: `board` names the pasteboard; the item lands in
                // `item`.
                if unsafe { PasteboardGetItemIdentifier(board.0, 1, &mut item) }
                    != 0
                {
                    return Ok(None);
                }
                let mut data = ptr::null();
                // SAFETY: `item` names an item of `board`; its data lands in
                // `data`, a copy this code releases.
                let copied = unsafe {
                    PasteboardCopyItemFlavorData(
                        board.0, item, flavor.0, &mut data,
                    )
                };
                if copied != 0 || data.is_null() {
                    return Ok(None);
                }
                let data = Held::new(data)?;
                // SAFETY: `data` holds CFDataGetLength bytes from
                // CFDataGetBytePtr while it stands.
                let text = unsafe {
                    let length = CFDataGetLength(data.0).max(0) as usize;
                    let bytes = CFDataGetBytePtr(data.0);
                    let bytes = slice::from_raw_parts(bytes, length);
                    String::from_utf8_lossy(bytes).into_owned()
                };
                Ok(Some(text))
            }

            /// Clears the pasteboard and puts `text` as its first item in the
            /// flavor `PLAIN_TEXT`.
            async fn set(&mut self, text: &str) -> Result<()> {
                let (board, flavor) = Self::open()?;
                let length = isize::try_from(text.len())
                    .map_err(|_| ErrorKind::InvalidInput)?;
                // SAFETY: `text` holds `length` bytes for the copy of the
                // make.
                let data =
                    unsafe { CFDataCreate(ptr::null(), text.as_ptr(), length) };
                let data = Held::new(data)?;
                let item = ptr::without_provenance(1);
                // SAFETY: `board`, `flavor` and `data` name their objects; the
                // item 1 names the one item this task puts.
                let put = unsafe {
                    PasteboardClear(board.0) == 0
                        && PasteboardPutItemFlavor(
                            board.0, item, flavor.0, data.0, 0,
                        ) == 0
                };
                match put {
                    true => Ok(()),
                    false => Err(ErrorKind::PermissionDenied.into()),
                }
            }
        }

        /// The input of one viewer: the point of its pointer, its button of
        /// the X protocol held, zero for none, and the flags of its modifier
        /// keys held.
        struct Hand {
            point: Point,
            held: u8,
            flags: u64,
        }

        impl Hand {
            /// Posts the message `message` of the viewer as one event of
            /// Quartz with the flags of the modifier keys held: the pointer
            /// as a move, or a drag while a button stays held, to its point
            /// of the picture; a button at the point of the pointer; a notch
            /// of the wheel as a turn of one line, its release holding no
            /// event; a key by its virtual key code of macOS; button 0, a
            /// button past `WHEEL_DOWN`, a key code outside `KEYS` and a
            /// message of another kind or length answer `InvalidData`, and
            /// an event Quartz finds no room for `OutOfMemory`.
            fn post(
                &mut self,
                message: &[u8],
                monitor: Option<&Monitor>,
            ) -> Result<()> {
                let source = ptr::null();
                // SAFETY: each make takes plain values and answers an event
                // of its own or null.
                let event = unsafe {
                    match *message {
                        [POINTER, x_high, x_low, y_high, y_low] => {
                            let (x, y) = Monitor::position(
                                monitor,
                                [x_high, x_low],
                                [y_high, y_low],
                            );
                            self.point = Point {
                                x: x.into(),
                                y: y.into(),
                            };
                            let moves = MOVES.get(usize::from(self.held));
                            let (kind, button) =
                                *moves.ok_or(ErrorKind::InvalidData)?;
                            CGEventCreateMouseEvent(
                                source, kind, self.point, button,
                            )
                        }
                        [BUTTON, WHEEL_UP | WHEEL_DOWN, 0] => return Ok(()),
                        [BUTTON, WHEEL_UP, _] => CGEventCreateScrollWheelEvent(
                            source, UNIT_LINE, 1, 1,
                        ),
                        [BUTTON, WHEEL_DOWN, _] => {
                            CGEventCreateScrollWheelEvent(
                                source, UNIT_LINE, 1, -1,
                            )
                        }
                        [BUTTON, button, pressed] => {
                            let index = usize::from(button).checked_sub(1);
                            let found = index.and_then(|at| BUTTONS.get(at));
                            let (down, up, number) =
                                *found.ok_or(ErrorKind::InvalidData)?;
                            let (kind, held) = if pressed == 0 {
                                (up, 0)
                            } else {
                                (down, button)
                            };
                            self.held = held;
                            CGEventCreateMouseEvent(
                                source, kind, self.point, number,
                            )
                        }
                        [KEY, code, pressed] => {
                            let found =
                                KEYS.iter().find(|(at, ..)| *at == code);
                            let (_, key, flag) =
                                *found.ok_or(ErrorKind::InvalidData)?;
                            if pressed == 0 {
                                self.flags &= !flag;
                            } else {
                                self.flags |= flag;
                            }
                            CGEventCreateKeyboardEvent(
                                source,
                                key,
                                pressed != 0,
                            )
                        }
                        _ => return Err(ErrorKind::InvalidData.into()),
                    }
                };
                if event.is_null() {
                    return Err(ErrorKind::OutOfMemory.into());
                }
                // SAFETY: `event` names the event just made, posted once and
                // released once.
                unsafe {
                    CGEventSetFlags(event, self.flags);
                    CGEventPost(TAP, event);
                    CFRelease(event);
                }
                Ok(())
            }
        }
    }
}

cfg_select! {
    target_os = "linux" => {
        /// Whether the screen offers its sound: where `SOUND_SOURCE` names a
        /// source.
        fn audible() -> bool {
            !SOUND_SOURCE.is_empty()
        }

        // 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든
        // 제어가 즉각 가능하게 한다." and "원격 데스크톱도 마찬가지다,
        // 로컬 컨트롤러가 없다면 원격 데스크톱도 없다."
        /// The head of the line of a capture pipeline through `LAUNCH`: the
        /// X display of the screen of `screen` and its Xauthority file in
        /// the environment of `PROGRAM`.
        async fn head(
            display: Option<&str>,
            authority: Option<&str>,
        ) -> Result<Vec<String>> {
            let (display, authority) = screen(display, authority).await?;
            let mut head = Vec::from([format!("{DISPLAY_SET}{display}")]);
            let authority =
                authority.map(|file| format!("{AUTHORITY_SET}{file}"));
            head.extend(authority);
            head.push(String::from(PROGRAM));
            Ok(head)
        }

        /// The X display of the screen and its Xauthority file: `display`
        /// and `authority` of the switches when the display stands among
        /// them, else the display and the file after `-auth` among the
        /// arguments of the first X server of the processes of procfs, each
        /// line of arguments taken through one eDMA read of one page, since
        /// a file of procfs answers a statx size of zero; a machine with
        /// neither answers `NotFound`.
        async fn screen(
            display: Option<&str>,
            authority: Option<&str>,
        ) -> Result<(String, Option<String>)> {
            if let Some(display) = display {
                let authority = authority.map(String::from);
                return Ok((String::from(display), authority));
            }
            let processes = PathBuf::try_from(PROCESSES)?;
            let processes = fs_stream::listdir(&processes).await?;
            let processes: Vec<_> = processes.try_collect().await?;
            let processes = processes
                .iter()
                .filter_map(|process| process.name().ok()?.to_str().ok());
            let mut line = Vec::new();
            for process in processes
                .filter(|process| process.bytes().all(|b| b.is_ascii_digit()))
            {
                let path = format!("{PROCESSES}/{process}/{COMMAND_LINE}");
                let options = FileOptions::default().read_only();
                // A process that ended after the listing holds no file.
                let path = PathBuf::try_from(&*path)?;
                let Ok(file) = File::open(&path, options).await else {
                    continue;
                };
                line.clear();
                let fd = file.as_raw_fd();
                let read = pipe::pread(fd, 0, &mut line, PAGE, false).await;
                file.close().await?;
                if read.is_err() {
                    continue;
                }
                let mut arguments = line
                    .split(|&b| b == 0)
                    .filter_map(|argument| core::str::from_utf8(argument).ok());
                let (mut display, mut authority) = (None, None);
                while let Some(argument) = arguments.next() {
                    if argument == AUTH {
                        authority = arguments.next();
                    } else if argument.strip_prefix(DISPLAY_HEAD).is_some_and(
                        |number| {
                            !number.is_empty()
                                && number.bytes().all(|b| b.is_ascii_digit())
                        },
                    ) {
                        display = Some(argument);
                    }
                }
                if let (Some(display), Some(authority)) = (display, authority) {
                    let authority = Some(String::from(authority));
                    return Ok((String::from(display), authority));
                }
            }
            Err(ErrorKind::NotFound.into())
        }
    }
    target_os = "macos" => {
        /// The head of the line of a capture pipeline, which `LAUNCH` starts
        /// itself on the screen of the session: empty.
        async fn head(_: Option<&str>, _: Option<&str>) -> Result<Vec<String>> {
            Ok(Vec::new())
        }

        // 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬
        // 컨트롤러와 HTTP 프로토콜 상에서 통신하는 것을 원칙으로 한다."
        /// The head of the line of a sound pipeline: the loopback source of
        /// the PCM of a new private tap of the session, whose task feeds the
        /// pipeline once it connects and ends the tap with it; a macOS
        /// without taps answers `Unsupported`.
        async fn sound_head() -> Result<Vec<String>> {
            let (tap, rate) = Tap::open()?;
            let (listener, port) = listen().await?;
            drop(spawn_local(tap.feed(listener)));
            let source = TAP_SOURCE.iter().map(|part| String::from(*part));
            let port = format!("{SINK_PORT}{port}");
            let parse = TAP_PARSE.iter().map(|part| String::from(*part));
            let rate = format!("{TAP_RATE}{rate}");
            Ok(source.chain([port]).chain(parse).chain([rate]).collect())
        }

        /// Whether the screen offers its sound: on a macOS with the taps of
        /// Core Audio whose TCC grants the controller the sound of the
        /// session.
        fn audible() -> bool {
            Tap::available()
        }
    }
    _ => {
        /// The head of the line of a capture pipeline, which `LAUNCH` starts
        /// itself on the screen of the session: empty.
        async fn head(_: Option<&str>, _: Option<&str>) -> Result<Vec<String>> {
            Ok(Vec::new())
        }

        // 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬
        // 컨트롤러와 HTTP 프로토콜 상에서 통신하는 것을 원칙으로 한다."
        /// The head of the line of a sound pipeline: empty where `LAUNCH`
        /// starts it itself in the session, and `Unsupported` where
        /// `SOUND_SOURCE` names no source.
        async fn sound_head() -> Result<Vec<String>> {
            match SOUND_SOURCE.is_empty() {
                true => Err(ErrorKind::Unsupported.into()),
                false => Ok(Vec::new()),
            }
        }

        /// Whether the screen offers its sound: where `SOUND_SOURCE` names a
        /// source.
        fn audible() -> bool {
            !SOUND_SOURCE.is_empty()
        }
    }
}

async fn spawn_pipeline(arguments: &[&str]) -> Result<u64> {
    #[cfg(windows)]
    if let Some(local) =
        known_folder(&crate::os::windows::FOLDERID_LOCAL_APP_DATA)
    {
        // Windows activates the packaged executable under its own package
        // identity even if the controller is running from the update directory.
        let alias =
            format!(r"{local}\Microsoft\WindowsApps\data-pond-gst-launch.exe");
        if let Ok(process) =
            process::spawn(&alias, arguments, WORKING, CLOSED, CLOSED).await
        {
            return Ok(process);
        }
    }
    // 교시: "단하나의하드코딩도용납안한다" The runtime stands in the folder of
    // programs the machine names, on whatever volume it installed to.
    cfg_select! {
        windows => {
            let programs =
                known_folder(&crate::os::windows::FOLDERID_PROGRAM_FILES);
            let programs = programs.ok_or(ErrorKind::NotFound)?;
            let launch = format!(r"{programs}\{LAUNCH}");
            process::spawn(&launch, arguments, WORKING, CLOSED, CLOSED).await
        }
        _ => process::spawn(LAUNCH, arguments, WORKING, CLOSED, CLOSED).await,
    }
}

/// The loopback listener of a capture pipeline on the first free port of
/// `PORTS`, and that port; on Windows the ports the TCP table of the machine
/// names as listening are passed over first, since a bind there answers no
/// `AddrInUse`.
async fn listen() -> Result<(OwnedFd, u16)> {
    let held = cfg_select! {
        windows => listening()?,
        _ => Vec::new(),
    };
    for port in PORTS.filter(|port| !held.contains(port)) {
        let address = SocketAddr::V4(SocketAddrV4::new(LOOPBACK, port));
        let listener = match socket::bind_tcp(address).await {
            Ok(listener) => listener,
            Err(error) if *error.kind() == ErrorKind::AddrInUse => continue,
            Err(error) => return Err(error),
        };
        match socket::listen(listener.as_raw_fd(), BACKLOG).await {
            Ok(()) => return Ok((listener, port)),
            Err(error) if *error.kind() == ErrorKind::AddrInUse => continue,
            Err(error) => return Err(error),
        }
    }
    Err(ErrorKind::AddrInUse.into())
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
/// The IPv4 ports of the machine that a TCP listener holds, read from the
/// TCP table of the kernel through the IP helper.
#[cfg(windows)]
fn listening() -> Result<Vec<u16>> {
    let (class, family) = LISTENERS;
    let (row, port_at, rows_at) = LISTENER_ROW;
    let mut size = 0_u32;
    // SAFETY: a null table of zero bytes asks for its size alone.
    let sized = unsafe {
        GetExtendedTcpTable(ptr::null_mut(), &mut size, 0, family, class, 0)
    };
    if sized != MORE {
        bail!(NotFound, "TCP listeners, status {sized}");
    }
    let mut table = vec![0_u32; size.div_ceil(4).to_usize()];
    let words = table.as_mut_ptr().cast();
    // SAFETY: `table` holds the `size` bytes the call writes, at the
    // alignment of the words of its rows.
    let filled =
        unsafe { GetExtendedTcpTable(words, &mut size, 0, family, class, 0) };
    if filled != 0 {
        bail!(NotFound, "TCP listeners, status {filled}");
    }
    let count = table.first().copied().unwrap_or_default();
    let rows = table.get(rows_at..).unwrap_or_default();
    let rows = rows.chunks_exact(row).take(count.to_usize());
    // The port stands in the first two bytes of its word in network order.
    Ok(rows
        .filter_map(|words| words.get(port_at))
        .map(|word| {
            let [high, low, ..] = word.to_ne_bytes();
            u16::from_be_bytes([high, low])
        })
        .collect())
}

/// Reads the multipart stream of a pipeline on `stream` and hands the owner
/// on `queue` each part of it as `part`, then `ended` once the stream ends or
/// turns out of form.
async fn read(
    stream: OwnedFd,
    mut bytes: Vec<u8>,
    queue: TypedTx<Option<Order>, RawFd>,
    first: Option<Order>,
    mut part: impl FnMut(&[u8]) -> Result<Order>,
    ended: impl FnOnce() -> Order,
) -> Result<()> {
    let read = async {
        if let Some(order) = first {
            queue.send(Some(order)).await?;
        }
        let mut bounds = None;
        while let Some((start, end)) =
            read_part(stream.as_raw_fd(), &mut bytes, &mut bounds).await?
        {
            let order = part(&bytes[start..end])?;
            bytes.drain(..end);
            queue.send(Some(order)).await?;
        }
        Ok(())
    }
    .await;
    drop(stream);
    let stopped = queue.send(Some(ended())).await;
    read.and(stopped)
}

async fn read_part(
    fd: RawFd,
    bytes: &mut Vec<u8>,
    bounds: &mut Option<(usize, usize)>,
) -> Result<Option<(usize, usize)>> {
    loop {
        if let Some(range) = picture(bytes, bounds)? {
            return Ok(Some(range));
        }
        if socket::recv(fd, bytes, CHUNK, true).await? == 0 {
            return Ok(None);
        }
    }
}

/// Wraps one access unit. The sequence lets viewers detect a replaced delta
/// frame and resume decoding at the next keyframe.
fn video(codec: Codec, sequence: u32, payload: &[u8]) -> Vec<u8> {
    let key = match codec {
        Codec::Vp8 => payload[0] & 1 == 0,
        Codec::Avc => payload
            .windows(4)
            .any(|nal| nal[..3] == [0, 0, 1] && nal[3] & 0x1f == 5),
    };
    let mut frame = Vec::with_capacity(7 + payload.len());
    frame.extend_from_slice(&[VIDEO, codec as u8, u8::from(key)]);
    frame.extend_from_slice(&sequence.to_le_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// Wraps one Opus packet with the sound message tag.
fn sound(payload: &[u8]) -> Order {
    let mut packet = Vec::with_capacity(1 + payload.len());
    packet.push(SOUND);
    packet.extend_from_slice(payload);
    Order::Sound(packet)
}

/// The range of the first whole picture of the multipart stream `bytes`.
/// Keeps the parsed `bounds` while waiting for the rest of its payload.
fn picture(
    bytes: &[u8],
    bounds: &mut Option<(usize, usize)>,
) -> Result<Option<(usize, usize)>> {
    if bounds.is_none() {
        *bounds = picture_bounds(bytes)?;
    }
    if bounds.is_some_and(|(_, end)| bytes.len() >= end) {
        return Ok(bounds.take());
    }
    Ok(None)
}

/// Reads the first part's bounds once its head is complete.
fn picture_bounds(bytes: &[u8]) -> Result<Option<(usize, usize)>> {
    let Some(head) = bytes.windows(HEAD.len()).position(|end| end == HEAD)
    else {
        if bytes.len() > HEAD_LIMIT {
            return Err(ErrorKind::InvalidData.into());
        }
        return Ok(None);
    };
    if head > HEAD_LIMIT {
        return Err(ErrorKind::InvalidData.into());
    }
    let start = head + HEAD.len();
    let text = core::str::from_utf8(&bytes[..head])?;
    let length = text
        .split("\r\n")
        .find_map(|field| field.strip_prefix(LENGTH))
        .and_then(|length| length.trim().parse::<usize>().ok())
        .filter(|length| (1..=PICTURE_LIMIT).contains(length))
        .ok_or(ErrorKind::InvalidData)?;
    let end = start.checked_add(length).ok_or(ErrorKind::InvalidData)?;
    Ok(Some((start, end)))
}

/// Ends the capture pipeline of `capture` once, through the process work
/// of wasm-direct-core; its stream then ends, and `Ended` releases it.
async fn end(capture: &mut Option<(u64, bool)>) {
    if let Some((process, ended)) = capture
        && !*ended
    {
        let _ = process::terminate(*process).await;
        *ended = true;
    }
}

/// Releases the process of `capture`: the process work of wasm-direct-core
/// ends it when it still runs and reaps it, so the release waits on nothing.
async fn release(capture: &mut Option<(u64, bool)>) {
    if let Some((process, _)) = capture.take() {
        let _ = process::terminate(process).await;
        let _ = process::release(process).await;
    }
}

/// Closes the frame pipe of every viewer of `viewers`, so each viewer
/// leaves.
async fn leave(viewers: &mut Vec<(RawFd, TypedTx<Vec<u8>>)>) {
    for (_, viewer) in viewers.drain(..) {
        let _ = viewer.close().await;
    }
}

#[cfg(test)]
mod cases {
    use alloc::{format, string::String, vec, vec::Vec};
    use core::{
        future::{Ready, ready},
        net::{IpAddr, Ipv4Addr, SocketAddr},
    };

    use wasm_direct_core::{
        RuntimeBuilder,
        builtins::{pipe, socket},
        clap::Command,
        default::TryDefault,
        error::ErrorKind,
        fd::{AsRawFd, OwnedFd, RawFd},
        future::spawn_local,
        futures::future::join,
        pipe::TypedPipe2,
        result::Result,
    };

    use crate::http::Http;

    use super::{
        Codec, DEFAULT_BITRATE_KBPS, Desktop, Order, Resolution, StreamOptions,
        consts::{
            CLOSING, HANDSHAKE, ID, PICTURE_LIMIT, QUEUE, STATUS, UPGRADED,
        },
        picture, video,
    };

    #[test]
    fn stream_options_validate_the_requested_video_bitrate() {
        assert_eq!(
            StreamOptions::from_query(None, false).unwrap(),
            StreamOptions::default(),
        );
        assert_eq!(
            StreamOptions::from_query(
                Some("bitrateKbps=25000&resolution=1920x1080&fps=120"),
                true,
            )
            .unwrap(),
            StreamOptions {
                resolution: Some(Resolution {
                    width: 1920,
                    height: 1080
                }),
                bitrate_kbps: Some(25_000),
                fps: Some(120),
            },
        );
        assert_eq!(
            StreamOptions::from_query(Some("bitrateKbps=50000"), false)
                .unwrap()
                .bitrate_kbps,
            Some(50_000),
        );
        for query in [
            "fps=0",
            "fps=30&fps=120",
            "bitrateKbps=0",
            "bitrateKbps=50001",
            "bitrateKbps=fast",
            "bitrateKbps=4000&bitrateKbps=25000",
        ] {
            assert!(StreamOptions::from_query(Some(query), false).is_err());
        }
    }

    /// The key of the case whose machine has no address.
    const ABSENT: &str = "0";

    /// The key of the case of the other machine.
    const KEY: &str = "00000000-0000-0000-0000-000000000001";

    /// The local HTTP owner of the case.
    const LOCAL: SocketAddr = SocketAddr::new(LOOPBACK, 17_338);

    /// The address of the case for both machines.
    const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    /// The pictures the owner of the case hands each viewer.
    const PICTURES: u8 = 64;

    /// The HTTP owner of the other machine of the case.
    const REMOTE: SocketAddr = SocketAddr::new(LOOPBACK, 17_337);

    /// The key of the case whose machine accepts and answers nothing.
    const SILENT: &str = "1";

    /// The bytes of each picture of the case.
    const SIZE: usize = 1 << 20;

    /// The listener of the case that accepts and answers nothing.
    const STILL: SocketAddr = SocketAddr::new(LOOPBACK, 17_336);

    /// The HTTP owner of the case of two viewers.
    const VIEWERS: SocketAddr = SocketAddr::new(LOOPBACK, 17_359);

    /// Asks the route of the key `key` on the local HTTP owner with the
    /// opening handshake and reads the first `length` bytes of its answer,
    /// and after an upgrade, once `upgraded` ends, every further byte to the
    /// end of the stream; the viewer then closes its connection, which the
    /// owner keeps after any other answer.
    async fn ask(
        key: &str,
        length: usize,
        upgraded: impl Future<Output = Result<()>>,
    ) -> Result<Vec<u8>> {
        let path = format!("/v1/desktop/{key}");
        let handshake = core::str::from_utf8(HANDSHAKE)?;
        let handshake = handshake.replacen("/v1/desktop", &path, 1);
        let viewer = socket::connect_tcp(LOCAL).await?;
        let fd = viewer.as_raw_fd();
        socket::send_exact(handshake.as_bytes(), fd).await?;
        let mut answer = vec![0; length];
        socket::recv_buf_exact(fd, &mut answer).await?;
        if answer == UPGRADED {
            upgraded.await?;
            while socket::recv(fd, &mut answer, 4_096, false).await? > 0 {}
        }
        viewer.close().await?;
        Ok(answer)
    }

    /// Skips the viewer's control messages and reads through the final picture.
    async fn last(fd: RawFd) -> Result<()> {
        let mut head = [0; 2];
        let mut extended = [0; 8];
        let mut payload = vec![0; SIZE];
        loop {
            socket::recv_buf_exact(fd, &mut head).await?;
            let length = match head[1] {
                127 => {
                    socket::recv_buf_exact(fd, &mut extended).await?;
                    usize::try_from(u64::from_be_bytes(extended))
                        .map_err(|_| ErrorKind::InvalidData)?
                }
                126 => {
                    let mut short = [0; 2];
                    socket::recv_buf_exact(fd, &mut short).await?;
                    usize::from(u16::from_be_bytes(short))
                }
                length => usize::from(length),
            };
            if length > SIZE || head[0] == 0x88 {
                return Err(ErrorKind::InvalidData.into());
            }
            socket::recv_buf_exact(fd, &mut payload[..length]).await?;
            if head[0] == 0x82 && length == SIZE && payload[1] == PICTURES - 1 {
                return Ok(());
            }
        }
    }

    /// Opens a viewer of the remote desktop owner of the case at `VIEWERS`
    /// through the opening handshake, which the owner answers with its
    /// upgrade.
    async fn open(path: &str) -> Result<OwnedFd> {
        let viewer = socket::connect_tcp(VIEWERS).await?;
        let fd = viewer.as_raw_fd();
        let handshake = core::str::from_utf8(HANDSHAKE)?;
        let handshake = handshake.replacen("/v1/desktop", path, 1);
        socket::send_exact(handshake.as_bytes(), fd).await?;
        let mut answer = vec![0; UPGRADED.len()];
        socket::recv_buf_exact(fd, &mut answer).await?;
        assert_eq!(answer, UPGRADED);
        Ok(viewer)
    }

    /// A viewer reaches the remote desktop of another machine through the
    /// route of its local HTTP owner: a key without an address answers 404,
    /// a key of a machine that accepts and answers nothing 504 after `WAIT`,
    /// and the route of a key upgrades the connection of the viewer once the
    /// HTTP owner of that machine upgrades the connection of the route to
    /// its owner; the stop of the remote desktop owner then ends its viewers
    /// whatever the capture pipeline does (a pipeline that fails to start
    /// has ended them already, and one that streams or stays silent ends at
    /// the stop), so the viewer reads each byte that machine sends until it
    /// ends the connection: the upgrade, the messages that machine sent ahead
    /// of its stop and the closing frame; the stops then end both HTTP owners
    /// and the remote desktop owner, each with `Ok(())`.
    #[test]
    fn a_viewer_reaches_another_machine() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let on = Desktop::switch(Command::new(ID))
                .get_matches_from([ID, "--desktop"]);
            let log: TypedPipe2<String> = pipe::pipe2(QUEUE).await.unwrap();
            let opened = Desktop::open(&on, log.tx.detach()).await;
            let desktop = opened.unwrap().unwrap();
            let mut remote =
                Http::listen(REMOTE, log.tx.detach()).await.unwrap();
            desktop.register(&mut remote);
            let mut local = Http::listen(LOCAL, log.tx.detach()).await.unwrap();
            desktop.register_local(
                &mut local,
                "4a20",
                Some(|key| match key {
                    ABSENT => None,
                    SILENT => Some(STILL),
                    _ => Some(REMOTE),
                }),
            );
            let still = socket::bind_tcp(STILL).await.unwrap();
            socket::listen(still.as_raw_fd(), 1).await.unwrap();
            let stops = [remote.stop(), local.stop()];
            let stop = desktop.stop();
            let root: TypedPipe2<Result<()>> = pipe::pipe2(2).await.unwrap();
            let asked = spawn_local(async move {
                let absent = ask(ABSENT, STATUS, ready(Ok(()))).await?;
                let silent = ask(SILENT, STATUS, ready(Ok(()))).await?;
                let viewed = ask(KEY, UPGRADED.len(), stop).await?;
                for stop in stops.iter().chain(&stops) {
                    stop.send(None).await?;
                }
                still.close().await?;
                Result::Ok((absent, silent, viewed))
            });
            let served =
                join(remote.run(root.tx.detach()), local.run(root.tx.detach()));
            let owners =
                join(desktop.run(None::<fn() -> Ready<Result<()>>>), served);
            let ((run, (remote, local)), asked) = join(owners, asked).await;
            run.unwrap();
            remote.unwrap();
            local.unwrap();
            root.rx.next().await.unwrap().unwrap();
            root.rx.next().await.unwrap().unwrap();
            root.rx.close().await.unwrap();
            root.tx.close().await.unwrap();
            log.rx.close().await.unwrap();
            log.tx.close().await.unwrap();
            let (absent, silent, viewed) = asked.unwrap();
            assert_eq!(absent, b"HTTP/1.1 404");
            assert_eq!(silent, b"HTTP/1.1 504");
            assert!(viewed.starts_with(UPGRADED));
            assert!(viewed.ends_with(&CLOSING));
        });
    }

    /// A viewer that reads nothing holds neither the owner nor another
    /// viewer: the owner hands `PICTURES` pictures of `SIZE` bytes, far past
    /// what the socket buffers of a still viewer take, to the frame pipe of
    /// each of two viewers, each hand ends at once, and the viewer that reads
    /// takes the last picture whole; each viewer leaves once the owner closes
    /// its pipe, and the stops end the HTTP owner with `Ok(())`.
    #[test]
    fn a_still_viewer_holds_no_picture() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let queue = pipe::pipe2(QUEUE).await.unwrap();
            let log: TypedPipe2<String> = pipe::pipe2(QUEUE).await.unwrap();
            let desktop = Desktop {
                queue,
                session_count: Default::default(),
                display: None,
                authority: None,
                home: None,
                log: log.tx.detach(),
            };
            let mut http =
                Http::listen(VIEWERS, log.tx.detach()).await.unwrap();
            desktop.register_local(&mut http, "4a20", None);
            let stop = http.stop();
            let root: TypedPipe2<Result<()>> = pipe::pipe2(1).await.unwrap();
            let owner = async {
                let still = open("/v1/desktop").await?;
                let reader = open("/v1/desktop/4a20?bitrateKbps=25000").await?;
                let mut viewers = Vec::new();
                for expected in [DEFAULT_BITRATE_KBPS, 25_000] {
                    let Some(Order::Join(id, viewer, None, bitrate_kbps, _)) =
                        desktop.queue.rx.next().await?
                    else {
                        return Err(ErrorKind::InvalidData.into());
                    };
                    assert_eq!(bitrate_kbps, expected);
                    viewers.push((id, viewer));
                }
                let shown = async {
                    for picture in 0..PICTURES {
                        for (_, viewer) in &viewers {
                            let mut frame = vec![picture; SIZE];
                            frame[0] = super::VIDEO;
                            frame[1] = picture;
                            viewer.send(frame).await?;
                        }
                    }
                    Result::Ok(())
                };
                let (shown, read) = join(shown, last(reader.as_raw_fd())).await;
                shown.and(read)?;
                for (id, viewer) in viewers {
                    viewer.close().await?;
                    let Some(Order::Leave(left)) =
                        desktop.queue.rx.next().await?
                    else {
                        return Err(ErrorKind::InvalidData.into());
                    };
                    assert_eq!(left, id);
                }
                still.close().await?;
                reader.close().await?;
                stop.send(None).await?;
                stop.send(None).await
            };
            let (served, owned) = join(http.run(root.tx.detach()), owner).await;
            served.unwrap();
            owned.unwrap();
            root.rx.next().await.unwrap().unwrap();
            root.rx.close().await.unwrap();
            root.tx.close().await.unwrap();
            log.rx.close().await.unwrap();
            log.tx.close().await.unwrap();
        });
    }

    /// The owner opens only under its switch and answers zero sessions while
    /// no viewer stands.
    #[test]
    fn the_owner_answers_zero_sessions_without_viewers() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let command = Desktop::switch(Command::new(ID));
            let off = command.clone().get_matches_from([ID]);
            let log: TypedPipe2<String> = pipe::pipe2(QUEUE).await.unwrap();
            let absent = Desktop::open(&off, log.tx.detach()).await;
            assert!(absent.unwrap().is_none());
            let on = command.get_matches_from([ID, "--desktop"]);
            let opened = Desktop::open(&on, log.tx.detach()).await;
            let desktop = opened.unwrap().unwrap();
            let sessions = desktop.sessions();
            assert_eq!(sessions().await.unwrap(), 0);
            let stop = desktop.stop();
            let asked = async {
                let count = sessions().await;
                stop.await.unwrap();
                count
            };
            let (run, count) =
                join(desktop.run(None::<fn() -> Ready<Result<()>>>), asked)
                    .await;
            run.unwrap();
            assert_eq!(count.unwrap(), 0);
            log.rx.close().await.unwrap();
            log.tx.close().await.unwrap();
        });
    }

    #[test]
    fn the_stream_splits_into_vp8_frames() {
        let part = b"--frame\r\nContent-Type: video/x-vp8\r\n\
            Content-Length: 3\r\n\r\nabc\r\n--frame";
        let start = part.windows(3).position(|bytes| bytes == b"abc").unwrap();
        let end = start + 3;
        let mut bounds = None;
        assert_eq!(picture(&part[..20], &mut bounds).unwrap(), None);
        assert_eq!(bounds, None);
        assert_eq!(picture(&part[..end - 1], &mut bounds).unwrap(), None);
        assert_eq!(bounds, Some((start, end)));
        assert_eq!(picture(part, &mut bounds).unwrap(), Some((start, end)));
        assert_eq!(bounds, None);
        let frame = video(Codec::Vp8, 0x1234_5678, &part[start..end]);
        assert_eq!(frame, b"\x01\x01\x00\x78\x56\x34\x12abc");
        let idr = b"\x00\x00\x00\x01\x67\x42\x00\x2a\x00\x00\x01\x65abc";
        let frame = video(Codec::Avc, 0, idr);
        assert_eq!(&frame[..7], b"\x01\x02\x01\x00\x00\x00\x00");
        let delta = b"\x00\x00\x01\x09\xf0\x00\x00\x00\x01\x41abc";
        let frame = video(Codec::Avc, 1, delta);
        assert_eq!(&frame[..7], b"\x01\x02\x00\x01\x00\x00\x00");
        let bare = b"--frame\r\nContent-Type: video/x-vp8\r\n\r\nabc";
        let fault = picture(bare, &mut bounds).unwrap_err();
        assert_eq!(*fault.kind(), ErrorKind::InvalidData);
        let long = [b'a'; 5000];
        let fault = picture(&long, &mut bounds).unwrap_err();
        assert_eq!(*fault.kind(), ErrorKind::InvalidData);
        let past = format!("Content-Length: {}\r\n\r\n", PICTURE_LIMIT + 1);
        let fault = picture(past.as_bytes(), &mut bounds).unwrap_err();
        assert_eq!(*fault.kind(), ErrorKind::InvalidData);
    }

    cfg_select! {
        target_os = "linux" => {
            /// The display and the Xauthority file of the switches name the
            /// screen ahead of the X servers of the machine, and the head of
            /// a capture pipeline sets both in the environment of its
            /// program.
            #[test]
            fn the_switches_name_the_screen() {
                let builder = RuntimeBuilder::try_default().unwrap();
                let runtime = builder.build_local().unwrap();
                runtime.block_on(async {
                    let screen = super::screen(Some(":7"), Some("/a")).await;
                    let screen = screen.unwrap();
                    assert_eq!(screen.0, ":7");
                    assert_eq!(screen.1.as_deref(), Some("/a"));
                    let head = super::head(Some(":7"), None).await.unwrap();
                    assert_eq!(head, ["DISPLAY=:7", "/usr/bin/gst-launch-1.0"]);
                });
            }
        }
        target_os = "macos" => {
            use crate::os::macos::{MASK_SHIFT, Point};

            /// Each message of a viewer becomes one event of Quartz (the
            /// pointer, a notch of the wheel and its release, the left Shift
            /// and the right Control), the flag of a modifier stands while
            /// its key stays held, and each message out of form answers
            /// `InvalidData`.
            #[test]
            fn each_message_of_a_viewer_as_one_event() {
                let point = Point { x: 0.0, y: 0.0 };
                let mut hand = super::Hand {
                    point,
                    held: 0,
                    flags: 0,
                };
                hand.post(&[0, 0, 100, 0, 200]).unwrap();
                hand.post(&[1, 4, 1]).unwrap();
                hand.post(&[1, 4, 0]).unwrap();
                hand.post(&[2, 42, 1]).unwrap();
                assert_eq!(hand.flags, MASK_SHIFT);
                hand.post(&[2, 42, 0]).unwrap();
                hand.post(&[2, 97, 1]).unwrap();
                hand.post(&[2, 97, 0]).unwrap();
                assert_eq!((hand.held, hand.flags), (0, 0));
                let faults: [&[u8]; 6] = [
                    &[1, 0, 1],
                    &[1, 6, 1],
                    &[2, 0, 1],
                    &[2, 89, 1],
                    &[3, 0, 0],
                    &[0, 1],
                ];
                for message in faults {
                    let fault = hand.post(message).unwrap_err();
                    assert_eq!(*fault.kind(), ErrorKind::InvalidData);
                }
            }
        }
        windows => {
            /// Each message of a viewer reaches the input stream of the
            /// desktop of the signed-in user (the pointer, a notch of the
            /// wheel and its release, the left Shift and the right Control),
            /// and each message out of form answers `InvalidData`.
            #[test]
            fn each_message_of_a_viewer_as_one_input() {
                let taken: [&[u8]; 7] = [
                    &[0, 0, 100, 0, 200],
                    &[1, 4, 1],
                    &[1, 4, 0],
                    &[2, 42, 1],
                    &[2, 42, 0],
                    &[2, 97, 1],
                    &[2, 97, 0],
                ];
                for message in taken {
                    super::inject(message).unwrap();
                }
                let faults: [&[u8]; 7] = [
                    &[1, 0, 1],
                    &[1, 6, 1],
                    &[2, 0, 1],
                    &[2, 89, 1],
                    &[2, 128, 0],
                    &[3, 0, 0],
                    &[0, 1],
                ];
                for message in faults {
                    let fault = super::inject(message).unwrap_err();
                    assert_eq!(*fault.kind(), ErrorKind::InvalidData);
                }
            }
        }
        _ => {}
    }
}
