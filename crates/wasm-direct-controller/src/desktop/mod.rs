//! The remote desktop of the controller.

mod consts;

cfg_select! {
    target_os = "linux" => {
        mod input;

        use wasm_direct_core::{
            builtins::fs_stream,
            fs::{File, FileOptions},
            futures::TryStreamExt,
            path::PathBuf,
        };

        use self::consts::{
            AUTH, AUTHORITY_SET, COMMAND_LINE, DISPLAY_HEAD, DISPLAY_SET, PAGE,
            PROCESSES, PROGRAM,
        };
        use self::input::Input;
    }
    target_os = "macos" => {
        use core::ptr;

        use crate::os::macos::{
            CFRelease, CGEventCreateKeyboardEvent, CGEventCreateMouseEvent,
            CGEventCreateScrollWheelEvent, CGEventPost, CGEventSetFlags, Point,
            TAP, UNIT_LINE,
        };

        use self::consts::{
            BUTTON, BUTTONS, KEY, KEYS, MOVES, POINTER, WHEEL_DOWN, WHEEL_UP,
        };
    }
    windows => {
        use crate::os::windows::{
            Event, INPUT_KEYBOARD, INPUT_MOUSE, Input, KEYEVENTF_EXTENDEDKEY,
            KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, KeyInput, MOUSEEVENTF_WHEEL,
            MouseInput, SendInput, SetCursorPos, WHEEL_DELTA,
        };

        use self::consts::{
            BUTTON, BUTTONS, EXTENDED, KEY, PLAIN, POINTER, WHEEL_DOWN,
            WHEEL_UP,
        };
    }
    _ => {}
}

use alloc::{format, string::String, vec::Vec};
use core::{
    net::{SocketAddr, SocketAddrV4},
    pin::pin,
};

use wasm_direct_core::{
    builtins::{pipe, process, socket, time},
    clap::{Arg, ArgAction, ArgMatches, Command},
    error::ErrorKind,
    fd::{AsRawFd, OwnedFd, RawFd},
    future::spawn_local,
    futures::{
        Stream, StreamExt,
        future::{Either, Fuse, FusedFuture, FutureExt, select},
    },
    pipe::{Pipe2, TypedPipe2, TypedTx},
    result::Result,
};
use wasm_direct_http::{HttpHandle, HttpResponse, WebSocketFrame};

use crate::http::Http;

use self::consts::{
    ANSWER, AUTHORITY_ENV, AUTHORITY_ID, BACKLOG, BINARY, CHUNK, CLOSED,
    CLOSING, DISPLAY_ENV, DISPLAY_ID, ENCODE, ENV, FRAMES, HANDSHAKE, HEAD,
    HEAD_LIMIT, ID, LAUNCH, LENGTH, LOOPBACK, PICTURE_LIMIT, PORTS, QUEUE,
    QUIET, ROUTE, SINK, SINK_PORT, SOURCE, START, STATUS, UPGRADED, VIEW, WAIT,
    WORKING,
};

/// An order of the remote desktop owner.
enum Order {
    /// A viewer joins: the descriptor of its frame receiver names it, and the
    /// owner takes the sending end of its frame pipe.
    Join(RawFd, TypedTx<Vec<u8>>),
    /// The viewer the descriptor names leaves.
    Leave(RawFd),
    /// One JPEG picture of the screen, read from the capture pipeline.
    Frame(Vec<u8>),
    /// The capture pipeline ended its stream.
    Ended,
    /// The owner answers the number of its viewers on the detached sending
    /// end of the pipe of the asker.
    Count(TypedTx<u32, RawFd>),
}

// 교시: "원격 데스크톱도 마찬가지다, 로컬 컨트롤러가 없다면 원격 데스크톱도
// 없다." and "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와
// HTTP 프로토콜 상에서 통신하는 것을 원칙으로 한다." and "아무 요청이 없는
// 상태에서는 프로세서 사용량이 0에 가까워야 한다."
/// The remote desktop owner of the controller: the local HTTP owner upgrades
/// `GET /v1/desktop` to a WebSocket of wasm-direct-http, and each binary
/// message carries one JPEG picture of the screen. One capture pipeline of
/// GStreamer, started through the process start of wasm-direct-core while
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
    display: Option<String>,
    authority: Option<String>,
    log: TypedTx<String, RawFd>,
}

impl Desktop {
    /// Adds the switch `--desktop` of the subsystem, also taken from its
    /// environment value `WASM_DIRECT_CONTROLLER_DESKTOP`, and the X display
    /// of the input of its viewers on Linux, `--desktop-display` and
    /// `--desktop-authority` (`DISPLAY`, `XAUTHORITY`), to the Clap command.
    pub fn switch(command: Command) -> Command {
        let switch = Arg::new(ID).long(ID).env(ENV).action(ArgAction::SetTrue);
        let display = Arg::new(DISPLAY_ID).long(DISPLAY_ID).env(DISPLAY_ENV);
        let authority =
            Arg::new(AUTHORITY_ID).long(AUTHORITY_ID).env(AUTHORITY_ENV);
        command.arg(switch).arg(display).arg(authority)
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
        Ok(Some(Self {
            queue,
            display,
            authority,
            log,
        }))
    }

    /// Registers the remote desktop at `/v1/desktop` of the local HTTP owner
    /// `http`, each viewer reaching the owner through the detached sending
    /// end of its pipe.
    pub fn register(&self, http: &mut Http) {
        let queue = self.queue.tx.detach();
        let display = self.display.clone();
        let authority = self.authority.clone();
        http.register(ROUTE, move || {
            let display = display.clone();
            let authority = authority.clone();
            Some(move |handle| {
                Self::serve(handle, queue, display.clone(), authority.clone())
            })
        })
    }

    // 교시: "원격 데스크톱도 마찬가지다, 로컬 컨트롤러가 없다면 원격
    // 데스크톱도 없다." and "VPN 홀펀칭 외 목적의 중계란 없다." and "로컬이든
    // 원격이든 리소스에 대한 모든 접근은 로컬 컨트롤러를 통해야 한다."
    /// Registers the remote desktop of the machine of a key at
    /// `/v1/desktop/<key>` of the local HTTP owner `http`, the HTTP owner of
    /// that machine standing at `peer` of the key in the network of the
    /// account.
    pub fn reach(http: &mut Http, peer: fn(&str) -> Option<SocketAddr>) {
        http.register(VIEW, move || {
            Some(move |handle| Self::view(handle, peer))
        })
    }

    // 교시: "하단 바 (VPN 연결 수, 원격 데스크톱 세션 숫자, 파일시스템 마운트
    // 수 등 수량을 아주 간단히 보여주고"
    /// The remote desktop sessions of the owner, for the telemetry: each ask
    /// hands the owner `Count` with the detached sending end of a pipe of its
    /// own and waits on the eDMA recv of that pipe for its one answer.
    pub fn sessions(&self) -> impl AsyncFn() -> Result<u32> + Copy + use<> {
        let queue = self.queue.tx.detach();
        async move || {
            let pipe = pipe::pipe2(ANSWER).await?;
            let answer = pipe.tx.detach();
            let outcome = async {
                queue.send(Some(Order::Count(answer))).await?;
                pipe.rx.next().await
            };
            let outcome = outcome.await;
            pipe.rx.close().await?;
            pipe.tx.close().await?;
            outcome
        }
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
        let mut viewers = Vec::new();
        let mut capture = None;
        let served = loop {
            let order = match self.queue.rx.next().await {
                Ok(Some(order)) => order,
                Ok(None) => break Ok(()),
                Err(error) => break Err(error),
            };
            let before = viewers.len();
            match order {
                Order::Join(id, viewer) => {
                    viewers.push((id, viewer));
                    if capture.is_none() {
                        capture = self.begin(&mut viewers).await;
                    }
                }
                Order::Leave(id) => {
                    viewers.retain(|(viewer, _)| *viewer != id);
                    if viewers.is_empty() {
                        end(&mut capture).await;
                    }
                }
                Order::Frame(frame) => {
                    let mut kept = Vec::with_capacity(viewers.len());
                    for (id, viewer) in viewers.drain(..) {
                        if viewer.send(frame.clone()).await.is_ok() {
                            kept.push((id, viewer));
                        }
                    }
                    viewers = kept;
                }
                Order::Ended => {
                    let asked = matches!(capture, Some((_, true)));
                    release(&mut capture).await;
                    if asked && !viewers.is_empty() {
                        capture = self.begin(&mut viewers).await;
                    } else {
                        leave(&mut viewers).await;
                    }
                }
                Order::Count(answer) => {
                    count(answer, &viewers, &self.log).await;
                }
            }
            if viewers.len() != before
                && let Some(changed) = &changed
                && let Err(error) = changed().await
            {
                let line = format!(
                    "failed to hand the change of the viewers: {error}"
                );
                let _ = self.log.send(line).await;
            }
        };
        leave(&mut viewers).await;
        end(&mut capture).await;
        while capture.is_some() {
            match self.queue.rx.next().await {
                Ok(Some(Order::Ended)) => release(&mut capture).await,
                Ok(Some(Order::Count(answer))) => {
                    count(answer, &viewers, &self.log).await;
                }
                _ => {}
            }
        }
        let closed = self.queue.rx.close().await;
        served.and(closed).and(self.queue.tx.close().await)
    }

    /// Starts the capture pipeline for `viewers`, who leave when it fails to
    /// start.
    async fn begin(
        &self,
        viewers: &mut Vec<(RawFd, TypedTx<Vec<u8>>)>,
    ) -> Option<(u64, bool)> {
        match self.start().await {
            Ok(process) => Some((process, false)),
            Err(error) => {
                let line = format!("failed to start the capture: {error}");
                let _ = self.log.send(line).await;
                leave(viewers).await;
                None
            }
        }
    }

    /// Starts the capture pipeline: a loopback listener on the first free
    /// port of `PORTS`, the pipeline connecting to it after the head of its
    /// line (the environment of the X display of the screen on Linux), and
    /// the reading task of the one connection it accepts, which hands the
    /// owner each picture and then `Ended`; a pipeline that connects nothing
    /// within `START`, measured by the sleep of the eDMA runtime, ends with
    /// `TimedOut`.
    async fn start(&self) -> Result<u64> {
        let head = head(self.display.as_deref(), self.authority.as_deref());
        let head = head.await?;
        let (listener, port) = listen().await?;
        let port = format!("{SINK_PORT}{port}");
        let mut arguments: Vec<_> = head.iter().map(String::as_str).collect();
        arguments.push(QUIET);
        arguments.extend(SOURCE.iter().chain(&ENCODE).chain(&SINK).copied());
        arguments.push(&port);
        let process =
            process::spawn(LAUNCH, &arguments, WORKING, CLOSED, CLOSED).await?;
        let accepted = socket::accept(listener.as_raw_fd());
        let slept = time::sleep(START);
        let accepted = match select(pin!(accepted), pin!(slept)).await {
            Either::Left((accepted, _)) => accepted,
            Either::Right(_) => Err(ErrorKind::TimedOut.into()),
        };
        let stream = match accepted {
            Ok(stream) => stream,
            Err(error) => {
                release(&mut Some((process, true))).await;
                return Err(error);
            }
        };
        drop(listener);
        let queue = self.queue.tx.detach();
        drop(spawn_local(read(stream, queue)));
        Ok(process)
    }

    // 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와
    // HTTP 프로토콜 상에서 통신하는 것을 원칙으로 한다."
    /// Serves one viewer for the request `handle` once its WebSocket stands:
    /// the sending end of its new frame pipe goes to the owner on `queue`
    /// under the descriptor of its receiver, and each picture leaves as one
    /// binary message until the owner closes that end or the viewer leaves,
    /// while each message of the viewer is its input on the X display
    /// `display` with the Xauthority file `authority`; then the owner takes
    /// `Leave` ahead of the close of the receiver, the pipe draining until
    /// the owner takes it, so the owner waits on no viewer that leaves while
    /// its queue stands full of pictures. One eDMA read of the frame
    /// pipe and one send of the WebSocket stand in flight side by side, each
    /// made again once it ends, in the fused form of the futures of
    /// wasm-direct-core (`future.rs:64-68`), and the newest picture takes the
    /// place of one still unsent, so the pipe drains at once whatever the
    /// viewer reads and the owner waits on no viewer.
    async fn serve(
        handle: HttpHandle,
        queue: TypedTx<Option<Order>, RawFd>,
        display: Option<String>,
        authority: Option<String>,
    ) -> Result<HttpResponse> {
        let mut socket = handle.upgrade_ws().await?;
        let Pipe2 { rx, tx } = pipe::pipe2(FRAMES).await?;
        let id = rx.as_raw_fd();
        queue.send(Some(Order::Join(id, tx))).await?;
        let served = {
            let (frames, sender) = socket.split();
            let shown = async {
                let mut next = pin!(rx.next().fuse());
                let mut sent = pin!(Fuse::terminated());
                let mut newest = None;
                loop {
                    match select(next.as_mut(), sent.as_mut()).await {
                        Either::Left((Ok(frame), _)) => {
                            next.set(rx.next().fuse());
                            newest = Some(frame);
                        }
                        Either::Left((Err(error), _))
                            if *error.kind() == ErrorKind::ConnectionReset =>
                        {
                            break Ok(());
                        }
                        Either::Left((Err(error), _))
                        | Either::Right((Err(error), _)) => break Err(error),
                        Either::Right((Ok(()), _)) => {}
                    }
                    if sent.is_terminated()
                        && let Some(frame) = newest.take()
                    {
                        let message = WebSocketFrame::new(BINARY, &frame);
                        sent.set(sender.send(message).fuse());
                    }
                }
            };
            let messages = frames.map(|frame| Vec::from(frame.bytes()));
            let pressed =
                press(messages, display.as_deref(), authority.as_deref());
            match select(pin!(shown), pin!(pressed)).await {
                Either::Left((shown, _)) => shown,
                Either::Right((pressed, _)) => pressed,
            }
        };
        let leave = queue.send(Some(Order::Leave(id)));
        let drained = async { while rx.next().await.is_ok() {} };
        let left = match select(pin!(leave), pin!(drained)).await {
            Either::Left((left, _)) => left,
            Either::Right((_, leave)) => leave.await,
        };
        let closed = rx.close().await;
        let response = socket.close().await;
        served.and(left).and(closed).and(response)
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
        let remote = match handle.path().rsplit('/').next().and_then(peer) {
            Some(address) => {
                let slept = time::sleep(WAIT);
                match select(pin!(upgrade(address)), pin!(slept)).await {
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
        let fd = handle.as_raw_fd();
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
            match select(pin!(carried), pin!(sent)).await {
                Either::Left((carried, _)) => carried,
                Either::Right((sent, _)) => sent,
            }
        };
        let closed = remote.close().await;
        let response = socket.close().await;
        viewed.and(closed).and(response)
    }
}

/// Connects to the HTTP owner at `address` and upgrades the connection to
/// its remote desktop, in the form of `Link::open` of wasm-direct-fs-driver
/// (`link/mod.rs:43-65`): an answer other than the 101 of wasm-direct-http
/// answers `InvalidData`, a status line outside `HTTP/1.1 101` as soon as
/// its first `STATUS` bytes arrive, and every failure after the connect
/// answers after the connection closes.
async fn upgrade(address: SocketAddr) -> Result<OwnedFd> {
    let remote = socket::connect_tcp(address).await?;
    let fd = remote.as_raw_fd();
    let mut upgraded = [0; UPGRADED.len()];
    let (status, rest) = upgraded.split_at_mut(STATUS);
    let upgrade = async {
        socket::send_exact(HANDSHAKE, fd).await?;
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

/// Carries each byte the connection `from` reads to the connection `to`
/// through the eDMA socket works until `from` ends its stream, holding back
/// a closing frame at the end of the bytes read until more bytes follow, so
/// the closing frame that ends the stream of `from` stays behind and the
/// viewer takes the one of its own connection alone (RFC 6455 clause 5.5.1).
async fn carry(from: RawFd, to: RawFd) -> Result<()> {
    let mut bytes = Vec::<u8>::new();
    while socket::recv(from, &mut bytes, CHUNK, false).await? > 0 {
        let held = if bytes.ends_with(&CLOSING) {
            CLOSING.len()
        } else {
            0
        };
        let sent = bytes.len().saturating_sub(held);
        socket::send_exact(&bytes[..sent], to).await?;
        bytes.drain(..sent);
    }
    Ok(())
}

cfg_select! {
    target_os = "linux" => {
        // 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든
        // 제어가 즉각 가능하게 한다."
        /// Takes each message of `messages` as the input of a viewer on the
        /// X display `display` with the Xauthority file `authority`, through
        /// one connection opened at the first message and closed at the end
        /// of the messages or at the first failure, which it answers; a
        /// viewer without messages opens nothing, and a screen absent from
        /// `screen` answers `NotFound`.
        async fn press(
            messages: impl Stream<Item = Vec<u8>>,
            display: Option<&str>,
            authority: Option<&str>,
        ) -> Result<()> {
            let mut messages = pin!(messages);
            let Some(message) = messages.next().await else {
                return Ok(());
            };
            let (display, authority) = screen(display, authority).await?;
            let input = Input::open(&display, authority.as_deref()).await?;
            let mut applied = input.apply(&message).await;
            while applied.is_ok() {
                let Some(message) = messages.next().await else {
                    break;
                };
                applied = input.apply(&message).await;
            }
            applied.and(input.close().await)
        }
    }
    windows => {
        // 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든
        // 제어가 즉각 가능하게 한다."
        /// Takes each message of `messages` as the input of a viewer on the
        /// desktop of the signed-in user and answers the first failure.
        async fn press(
            messages: impl Stream<Item = Vec<u8>>,
            _: Option<&str>,
            _: Option<&str>,
        ) -> Result<()> {
            let mut messages = pin!(messages);
            while let Some(message) = messages.next().await {
                inject(&message)?;
            }
            Ok(())
        }

        /// Hands the message `message` of a viewer to the input stream of
        /// the desktop: the pointer through SetCursorPos at its point of the
        /// picture, a button or a key through one SendInput, a key by its
        /// scan code of set 1; the release of a notch of the wheel holds no
        /// input; button 0, a button past `WHEEL_DOWN`, a key code outside
        /// `PLAIN` and `EXTENDED` and a message of another kind or length
        /// answer `InvalidData`, and an input the system holds back, such as
        /// one toward a window of a higher integrity, `PermissionDenied`.
        fn inject(message: &[u8]) -> Result<()> {
            let input = match *message {
                [POINTER, x_high, x_low, y_high, y_low] => {
                    let x = u16::from_be_bytes([x_high, x_low]);
                    let y = u16::from_be_bytes([y_high, y_low]);
                    // SAFETY: SetCursorPos takes two integers alone.
                    let moved = unsafe { SetCursorPos(x.into(), y.into()) };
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
        /// at the tap of the human interface devices, and answers the first
        /// failure.
        async fn press(
            messages: impl Stream<Item = Vec<u8>>,
            _: Option<&str>,
            _: Option<&str>,
        ) -> Result<()> {
            let mut messages = pin!(messages);
            let point = Point { x: 0.0, y: 0.0 };
            let mut hand = Hand {
                point,
                held: 0,
                flags: 0,
            };
            while let Some(message) = messages.next().await {
                hand.post(&message)?;
            }
            Ok(())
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
            fn post(&mut self, message: &[u8]) -> Result<()> {
                let source = ptr::null();
                // SAFETY: each make takes plain values and answers an event
                // of its own or null.
                let event = unsafe {
                    match *message {
                        [POINTER, x_high, x_low, y_high, y_low] => {
                            let x = u16::from_be_bytes([x_high, x_low]);
                            let y = u16::from_be_bytes([y_high, y_low]);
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
                let mut line = Vec::new();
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
    _ => {
        /// The head of the line of a capture pipeline, which `LAUNCH` starts
        /// itself on the screen of the session: empty.
        async fn head(_: Option<&str>, _: Option<&str>) -> Result<Vec<String>> {
            Ok(Vec::new())
        }
    }
}

/// The loopback listener of a capture pipeline on the first free port of
/// `PORTS`, and that port.
async fn listen() -> Result<(OwnedFd, u16)> {
    for port in PORTS {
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

/// Reads the multipart stream of the capture pipeline on `stream` and hands
/// the owner on `queue` each picture of it, then `Ended` once the stream
/// ends or turns out of form.
async fn read(
    stream: OwnedFd,
    queue: TypedTx<Option<Order>, RawFd>,
) -> Result<()> {
    let mut bytes = Vec::new();
    let read = loop {
        match picture(&bytes) {
            Ok(Some((start, end))) => {
                let frame = Vec::from(&bytes[start..end]);
                bytes.drain(..end);
                if let Err(error) = queue.send(Some(Order::Frame(frame))).await
                {
                    break Err(error);
                }
                continue;
            }
            Ok(None) => {}
            Err(error) => break Err(error),
        }
        match socket::recv(stream.as_raw_fd(), &mut bytes, CHUNK, false).await {
            Ok(0) => break Ok(()),
            Ok(_) => {}
            Err(error) => break Err(error),
        }
    };
    drop(stream);
    read.and(queue.send(Some(Order::Ended)).await)
}

/// The range of the first whole picture of the multipart stream `bytes`
/// and the end of its part, `None` while the part stands incomplete, or
/// `InvalidData` for a head past `HEAD_LIMIT`, without its length or with a
/// length past `PICTURE_LIMIT`.
fn picture(bytes: &[u8]) -> Result<Option<(usize, usize)>> {
    let Some(head) = bytes.windows(HEAD.len()).position(|end| end == HEAD)
    else {
        if bytes.len() > HEAD_LIMIT {
            return Err(ErrorKind::InvalidData.into());
        }
        return Ok(None);
    };
    let start = head + HEAD.len();
    let text = core::str::from_utf8(&bytes[..head])?;
    let length = text
        .split("\r\n")
        .find_map(|field| field.strip_prefix(LENGTH))
        .and_then(|length| length.trim().parse::<usize>().ok())
        .filter(|length| *length <= PICTURE_LIMIT)
        .ok_or(ErrorKind::InvalidData)?;
    let end = start.checked_add(length).ok_or(ErrorKind::InvalidData)?;
    Ok((bytes.len() >= end).then_some((start, end)))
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

/// Answers the asker on `answer` with the number of `viewers`, the remote
/// desktop sessions the owner serves; a fault leaves one line on `log`.
async fn count(
    answer: TypedTx<u32, RawFd>,
    viewers: &[(RawFd, TypedTx<Vec<u8>>)],
    log: &TypedTx<String, RawFd>,
) {
    let sessions = u32::try_from(viewers.len()).unwrap_or(u32::MAX);
    if let Err(error) = answer.send(sessions).await {
        let line = format!("failed to answer the sessions: {error}");
        let _ = log.send(line).await;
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
        Desktop, Order,
        consts::{
            CLOSING, HANDSHAKE, ID, PICTURE_LIMIT, QUEUE, STATUS, UPGRADED,
        },
        picture,
    };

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
    const VIEWERS: SocketAddr = SocketAddr::new(LOOPBACK, 17_339);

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

    /// Reads the binary messages of the viewer `fd`, each of `SIZE` bytes
    /// under a head of 10 bytes with its 64-bit length, until one carries
    /// the last picture of the case.
    async fn last(fd: RawFd) -> Result<()> {
        let mut head = vec![0; 10];
        let mut picture = vec![0; SIZE];
        while picture[0] != PICTURES - 1 {
            socket::recv_buf_exact(fd, &mut head).await?;
            socket::recv_buf_exact(fd, &mut picture).await?;
        }
        Ok(())
    }

    /// Opens a viewer of the remote desktop owner of the case at `VIEWERS`
    /// through the opening handshake, which the owner answers with its
    /// upgrade.
    async fn open() -> Result<OwnedFd> {
        let viewer = socket::connect_tcp(VIEWERS).await?;
        let fd = viewer.as_raw_fd();
        socket::send_exact(HANDSHAKE, fd).await?;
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
    /// ends the connection; the stops then end both HTTP owners and the
    /// remote desktop owner, each with `Ok(())`.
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
            Desktop::reach(&mut local, |key| match key {
                ABSENT => None,
                SILENT => Some(STILL),
                _ => Some(REMOTE),
            });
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
            assert_eq!(viewed, [UPGRADED, &CLOSING].concat());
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
                display: None,
                authority: None,
                log: log.tx.detach(),
            };
            let mut http =
                Http::listen(VIEWERS, log.tx.detach()).await.unwrap();
            desktop.register(&mut http);
            let stop = http.stop();
            let root: TypedPipe2<Result<()>> = pipe::pipe2(1).await.unwrap();
            let owner = async {
                let still = open().await?;
                let reader = open().await?;
                let mut viewers = Vec::new();
                for _ in 0..2 {
                    let Some(Order::Join(id, viewer)) =
                        desktop.queue.rx.next().await?
                    else {
                        return Err(ErrorKind::InvalidData.into());
                    };
                    viewers.push((id, viewer));
                }
                let shown = async {
                    for picture in 0..PICTURES {
                        for (_, viewer) in &viewers {
                            viewer.send(vec![picture; SIZE]).await?;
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
    /// no viewer stands, and the multipart stream of a capture pipeline
    /// splits into its pictures: an incomplete part waits, a whole part names
    /// its picture, and a head past its limit or without its length answers
    /// `InvalidData`.
    #[test]
    fn the_stream_splits_into_pictures() {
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
        let part = b"--frame\r\nContent-Type: image/jpeg\r\n\
            Content-Length: 3\r\n\r\nabc\r\n--frame";
        assert_eq!(picture(&part[..20]).unwrap(), None);
        assert_eq!(picture(&part[..58]).unwrap(), None);
        assert_eq!(picture(part).unwrap(), Some((56, 59)));
        assert_eq!(&part[56..59], b"abc");
        let bare = b"--frame\r\nContent-Type: image/jpeg\r\n\r\nabc";
        let fault = picture(bare).unwrap_err();
        assert_eq!(*fault.kind(), ErrorKind::InvalidData);
        let long = [b'a'; 5000];
        let fault = picture(&long).unwrap_err();
        assert_eq!(*fault.kind(), ErrorKind::InvalidData);
        let past = format!("Content-Length: {}\r\n\r\n", PICTURE_LIMIT + 1);
        let fault = picture(past.as_bytes()).unwrap_err();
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
