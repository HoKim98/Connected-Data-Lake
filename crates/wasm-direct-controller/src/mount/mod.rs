//! The mount subsystem of the controller.

mod consts;

use alloc::{collections::BTreeMap, format, rc::Rc, string::String, vec::Vec};
use core::{
    mem,
    pin::{Pin, pin},
};

use wasm_direct_console::mount::Mount as Drive;
#[cfg(target_os = "macos")]
use wasm_direct_console::mount_state::MountState;
use wasm_direct_core::{
    builtins::{pipe, socket},
    clap::{Arg, ArgAction, ArgMatches, Command},
    error::ErrorKind,
    fd::{AsRawFd, RawFd},
    futures::{
        FutureExt,
        future::{Either, FusedFuture, join, select},
    },
    path::PathBuf,
    pipe::{Pipe2, TypedPipe2, TypedTx},
    primitive::{Primitive as _, U64Primitive as _},
    result::Result,
    serde::BytesSerialize,
};
use wasm_direct_fs_websocket::{
    command::Command as FileCommand, completion::Completion as FileCompletion,
    controller::Controller,
};
use wasm_direct_http::{HttpHandle, HttpMethod, HttpResponse, WebSocketFrame};

use crate::http::Http;

use self::consts::{
    ANSWER, BINARY, CHUNK, CLOSE, CONTENT_TYPE, DRIVES, ENTRY, ENV,
    FINAL_BINARY, FINAL_CLOSE, HAND, HEAD, ID, JSON, LENGTH, LENGTH_16,
    LENGTH_64, PIPE, QUEUE, ROUTE, STOP, STREAM, WHOLE,
};

/// The drive the mount owner runs: a mounted `Fuse` on Linux, and on
/// Windows the ask of a `WinFsp` drive, which the owner opens on a worker
/// of its own.
#[cfg(target_os = "macos")]
mod macos;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
type Driver = cfg_select! {
    target_os = "linux" => wasm_direct_fs_driver::fuse::Fuse,
    target_os = "macos" => macos::DriveRequest,
    _ => Asked,
};

/// A drive handed to the release that follows: on Linux the console
/// `Mount`, the root of the volume, the /dev/fuse descriptor and the state of
/// the drive, and on Windows the console `Mount` and the root of the volume,
/// which the release that follows mounts again at the letter of the drive
/// once the drive here ended.
type Handover = cfg_select! {
    windows => { (Drive, String) }
    _ => { (Drive, String, RawFd, Vec<u8>) }
};

/// The next frame of the mount driver: its payload and the count of the bytes
/// the socket still holds behind it, or `None` at the end of the mount.
type Frame = Result<Option<(Vec<u8>, u64)>>;

/// The device, the byte offset and the byte count of the blocks an answer
/// leaves to the send of its message, ahead of the completion entry.
type Splice = (RawFd, i64, u64);

/// What the answer of one message hands to the send of its completion: an
/// FS-over-WebSocket answer holds every byte of its message, and an
/// NVMe-over-WebSocket Read may leave the bytes of its blocks to a splice.
trait Answered {
    /// The completion leads the bytes of its splice, as an FS-over-WebSocket
    /// read answers, in place of following them.
    const LEAD: bool;

    /// The largest message the mount reads whole; a longer one reaches its
    /// answer as its command entry, its other bytes still in the socket.
    const WHOLE: usize;

    /// The splice the send of the message runs beside its completion.
    fn splice(self) -> Option<Splice>;

    // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각
    // 반응하고"
    /// Writes into `completion` the answer of the command of `message` whose
    /// answer met an Err, when that command is an FS-over-WebSocket Read or
    /// Write: the fault `Other`, a kind outside the faults the drive names,
    /// reaches the kernel as `EIO`, so the read or write waiting on it ends
    /// at once.
    fn fault(message: &[u8], completion: &mut Vec<u8>) {
        let Ok(command) = FileCommand::decode(message) else {
            return;
        };
        let opcode = command.opcode();
        if opcode == FileCommand::READ || opcode == FileCommand::WRITE {
            let fault = FileCompletion::fault(command.cid(), ErrorKind::Other);
            fault.encode(completion);
        }
    }
}

impl Answered for () {
    const LEAD: bool = false;
    const WHOLE: usize = usize::MAX;

    fn splice(self) -> Option<Splice> {
        None
    }
}

impl Answered for Option<Splice> {
    const LEAD: bool = false;
    const WHOLE: usize = WHOLE;

    fn splice(self) -> Option<Splice> {
        self
    }

    /// An NVMe-over-WebSocket answer meets an Err only at a message out of
    /// form or at the end of its link, so `completion` stays empty.
    fn fault(_: &[u8], _: &mut Vec<u8>) {}
}

/// The answer of an FS-over-WebSocket message: a read leaves the bytes of
/// its file to a splice behind its completion.
#[cfg(target_os = "linux")]
struct Lead(Option<Splice>);

#[cfg(target_os = "linux")]
impl Answered for Lead {
    const LEAD: bool = true;
    const WHOLE: usize = usize::MAX;

    fn splice(self) -> Option<Splice> {
        self.0
    }
}

/// The query of a release: the resource or the mount whose drive ends.
#[derive(serde::Deserialize)]
struct Release {
    resource: String,
}

enum ReleaseDrive {
    Resource(String),
    #[cfg(windows)]
    Letter(u8),
}

type ReleaseReply = TypedTx<core::result::Result<bool, ErrorKind>, RawFd>;

/// One order to the mount owner.
enum Order {
    // 교시: "모든 wasm-direct-fs 는 콘솔에서든 탐색기에서든 명령어로든
    // 언마운트가능한 상태로 하라."
    /// The live drive whose console `Mount` names the resource or the mount
    /// of the string ends, and the pipe takes whether it stood.
    Release(ReleaseDrive, ReleaseReply),
    /// A mount opens: the descriptor of its stop receiver names it, the
    /// owner takes the sending end of its stop pipe, and a drive of the
    /// machine names its console `Mount` and the root of its volume.
    Open(RawFd, TypedTx<Result<()>>, Option<(Drive, String)>),
    /// The macOS FSKit channel has completed its mount handshake.
    #[cfg(target_os = "macos")]
    Ready(RawFd, TypedTx<core::result::Result<(), ErrorKind>, RawFd>),
    /// The mount the descriptor names ends.
    Shut(RawFd, Option<ErrorKind>),
    /// A new drive, its target and the receiving end of its stop pipe,
    /// whose `Open` came ahead of its mount; the owner runs it as a work of
    /// its own, so the drive outlives the connection that asked it.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    Drive(Driver, String, wasm_direct_core::pipe::TypedRx<Result<()>>),
    /// The console `Mount` and the root of the volume of every live drive,
    /// answered on the pipe.
    List(TypedTx<Vec<(Drive, String)>, RawFd>),
    /// The hand to the release that follows: each live drive takes one
    /// message on its stop pipe, and the console `Mount`, the root of the
    /// volume, the /dev/fuse descriptor and the state of each drive that
    /// handed are answered on the pipe once every one of them has handed or
    /// ended.
    Hand(TypedTx<Vec<Handover>, RawFd>),
    /// The drive whose stop receiver the first descriptor names handed its
    /// /dev/fuse descriptor, the second, and its state.
    #[cfg(target_os = "linux")]
    Handed(RawFd, RawFd, Vec<u8>),
    /// The connection to the controller before this one, made ahead of the
    /// bind of the local HTTP owner: the first order of the owner, which
    /// takes the drives of that controller over it.
    #[cfg(target_os = "linux")]
    Take(wasm_direct_core::fd::OwnedFd),
    /// The stop comes next: the owner takes the sending end of the pipe of
    /// that stop and closes it once every drive has ended, ahead of the end
    /// of the mounts.
    End(TypedTx<Option<()>>),
    /// One fault line of a work of the owner, which the owner hands to the
    /// log owner.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    Fault(String),
}

// 교시: "Windows/Linux 에서의 마운트 빨리 구현해라. 마운트 드라이버는
// NVMe-over-WebSocket, FS-over-WebSocket 만 허용하고, 예외는 없다." and "모든
// 마운트 버튼은 현재 로컬 컨트롤러에 대한 마운트여야 한다." and "로컬이든
// 원격이든 리소스에 대한 모든 접근은 로컬 컨트롤러를 통해야 한다." and
// "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라 wasm-direct-core task
// spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당 작업담당자 task 를 전용으로
// 만들어 작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
// and "즉, 각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
// 서브시스템이기도 하다."
/// The mount owner of the controller: the local HTTP owner upgrades
/// `GET /v1/mount` to a WebSocket of wasm-direct-http, and each binary
/// message of the mount driver carries one FS-over-WebSocket command that
/// `Controller` answers through the eDMA file works of wasm-direct-core,
/// its completion leaving as one binary message. On Linux
/// `GET /v1/namespace?resource=<UUID>` upgrades the same way for the empty
/// disk of that UUID, and each binary message carries one NVMe-over-WebSocket
/// command of 64 bytes and its in-capsule data that `Namespace` of
/// wasm-direct-nvme-target answers, its completion entry of 16 bytes and the
/// bytes of a Read or an Identify leaving as one binary message. A message
/// out of form ends the connection. `POST /v1/mounts?resource=<UUID>` mounts
/// that resource of the machine as a drive under the service or account
/// directory, linked to `GET /v1/mount` of this
/// controller, and on Linux an empty disk of the machine as the block device
/// `/dev/nvme<N>n1` of the NVMe host of the kernel, whose target carries each
/// command to `GET /v1/namespace` of this controller, and
/// `GET /v1/mounts` answers the console `Mount` of every live
/// drive, and `reach` walks each path of the file works of the controller and
/// of the commands of each mount past its own drives, to the root of the volume
/// of each. Each
/// mount and each drive hands the owner the sending end of its own stop
/// pipe through the pipe of the owner, and the stop of the root closes the
/// drives first, so each drive aborts, unmounts and closes its link through
/// its own closing frame, and once every drive has ended every mount, so
/// each mount sends its closing frame and ends, and the owner ends with the
/// last of them.
/// The switch `--mount` turns it on; the owner waits on the eDMA recv of its
/// pipe, each mount on the eDMA socket recv of its connection and each drive
/// on the eDMA read of /dev/fuse, so a controller at rest spends zero CPU on
/// it.
pub struct Mount {
    queue: TypedPipe2<Option<Order>>,
    log: TypedTx<String, RawFd>,
}

impl Mount {
    /// Adds the switch `--mount` of the subsystem, also taken from its
    /// environment value `WASM_DIRECT_CONTROLLER_MOUNT`, to the Clap command.
    pub fn switch(command: Command) -> Command {
        let switch = Arg::new(ID).long(ID).env(ENV).action(ArgAction::SetTrue);
        let command = command.arg(switch);
        #[cfg(windows)]
        let command = command.arg(Arg::new(EJECT_DRIVE).long(EJECT_DRIVE));
        #[cfg(target_os = "macos")]
        let command = Self::mount_worker_switch(command);
        command
    }

    /// Opens the pipe of the owner when the switch stands in `switches`;
    /// each fault line of the owner and of its works goes to the log owner
    /// through `log`.
    pub async fn open(
        switches: &ArgMatches,
        log: TypedTx<String, RawFd>,
    ) -> Result<Option<Self>> {
        if !switches.get_flag(ID) {
            return Ok(None);
        }
        let queue = pipe::pipe2(QUEUE).await?;
        Ok(Some(Self { queue, log }))
    }

    /// Registers the mounts at `GET /v1/mount`, the drives at `/v1/mounts`
    /// and their hand at `/v1/hand` of the local HTTP owner, each holding a
    /// detached sending end of the pipe of the owner, the hand also the
    /// sending end `root` of the root owner.
    pub fn register(&self, http: &mut Http, root: TypedTx<Result<()>, RawFd>) {
        self.show(http);
        #[cfg(windows)]
        {
            let queue = self.queue.tx.detach();
            http.register(EJECT_ROUTE, move || {
                Some(move |handle| Self::eject_drive(handle, queue))
            });
        }
        let queue = self.queue.tx.detach();
        http.register(HAND, move || {
            Some(move |handle| Self::hand(handle, queue, root))
        })
    }

    // 교시: "애초에 모든 리소스는 로컬/원격을 구분할 필요조차 없다." and
    // "로컬이든 원격이든 리소스에 대한 모든 접근은 로컬 컨트롤러를 통해야
    // 한다."
    /// Registers the mounts at `GET /v1/mount` and the drives at
    /// `/v1/mounts` of the HTTP owner `http`, and on Linux the namespace of
    /// each empty disk at `GET /v1/namespace`, each holding a detached
    /// sending end of the pipe of the owner, so the HTTP owner of the network
    /// of the account shows the drives and the empty disks of this machine
    /// to the local controllers of the other machines and serves the drives
    /// they mount over the volumes of this machine.
    pub fn show(&self, http: &mut Http) {
        let queue = self.queue.tx.detach();
        http.register(ROUTE, move || {
            Some(move |handle| Self::link(handle, queue))
        });
        let queue = self.queue.tx.detach();
        http.register(DRIVES, move || {
            Some(move |handle| Self::drives(handle, queue))
        });
        cfg_select! {
            target_os = "linux" => {
                let queue = self.queue.tx.detach();
                http.register(NAMESPACE, move || {
                    Some(move |handle| Self::namespace(handle, queue))
                });
            }
            _ => {}
        }
    }

    // 교시: "제거 과정엔 종료 과정이 당연히 포함된다."
    /// The stop of the owner for the root owner: it hands the owner the
    /// sending end of a new stop pipe and then `None` through a detached
    /// sending end of its pipe, and answers once the owner closes that end,
    /// when every drive has ended, so a later stop of the local HTTP owner
    /// meets zero drive links.
    pub fn stop(&self) -> impl Future<Output = Result<()>> + use<> {
        let queue = self.queue.tx.detach();
        async move {
            let Pipe2 { rx, tx } = pipe::pipe2(STOP).await?;
            let sent = async {
                queue.send(Some(Order::End(tx))).await?;
                queue.send(None).await
            };
            if let Err(error) = sent.await {
                return rx.close().await.and(Err(error));
            }
            let _ = rx.next().await; // the end of the drives: a closed end
            rx.close().await
        }
    }

    // 교시: "사용자가 수동으로 새로고침 버튼을 누르는 오만한 UX 가 없어야
    // 한다."
    /// Holds the mounts until the stop and the end of the last mount, each
    /// drive that opens or ends ahead of the stop handed to `drives`, when
    /// given, then closes the pipe inside the work of the owner; a fault
    /// hands its outcome to the root owner through `root`, and the owner
    /// then waits for its stop, so the stop lands on an open pipe.
    pub async fn run(
        self,
        root: TypedTx<Result<()>, RawFd>,
        drives: Option<impl AsyncFn() -> Result<()>>,
    ) -> Result<()> {
        let outcome = self.hold(drives.as_ref()).await;
        if outcome.is_err() {
            root.send(outcome).await?;
            while let Ok(Some(_)) = self.queue.rx.next().await {}
        }
        let closed = self.queue.rx.close().await;
        closed.and(self.queue.tx.close().await)
    }

    /// Keeps the stop end of each live mount and drive until the stop, then
    /// ends the drives first, closes the stop end the stop handed in once
    /// they have ended, and ends the mounts; each new drive becomes a work
    /// of the owner, and each listing takes the drives that stand, none once
    /// the stop came. A hand sends one message on the stop pipe of each live
    /// drive and answers once each of them has handed or ended, a hand
    /// beside it answering none, and a stop that comes meanwhile takes its
    /// turn after that answer. Each drive that opens or ends ahead of the
    /// stop goes to `drives`, when given, whose fault leaves the drives as
    /// they stand.
    async fn hold(
        &self,
        drives: Option<&impl AsyncFn() -> Result<()>>,
    ) -> Result<()> {
        let mut mounts = BTreeMap::new();
        let mut releasing = BTreeMap::<RawFd, Vec<ReleaseReply>>::new();
        let (mut end, mut hand, mut stopped) = (None, None, false);
        while !stopped || hand.is_some() {
            let Some(order) = self.queue.rx.next().await? else {
                stopped = true;
                continue;
            };
            let mut changed = false;
            match order {
                Order::Open(id, stop, drive) => {
                    changed = cfg_select! {
                        target_os = "macos" => drive.as_ref().is_some_and(|(drive, _)| {
                            drive.state == MountState::MOUNTED
                        }),
                        _ => drive.is_some(),
                    };
                    mounts.insert(id, (Some(stop), drive));
                }
                #[cfg(target_os = "macos")]
                Order::Ready(id, answer) => {
                    let result = match mounts.get_mut(&id) {
                        Some((Some(_), Some((drive, _)))) => {
                            drive.state = MountState::MOUNTED;
                            changed = true;
                            Ok(())
                        }
                        _ => Err(ErrorKind::ConnectionAborted),
                    };
                    let _ = answer.send(result).await;
                }
                Order::Shut(id, fault) => {
                    if let Some((stop, drive)) = mounts.remove(&id) {
                        let handing = stop.is_some();
                        if let Some(stop) = stop {
                            stop.close().await?;
                        }
                        changed = drive.is_some();
                        if let (true, true, Some((_, _, live))) =
                            (handing, changed, &mut hand)
                        {
                            *live -= 1;
                        }
                    }
                    if let Some(waiters) = releasing.remove(&id) {
                        let result = fault.map_or(Ok(true), Err);
                        for waiter in waiters {
                            let _ = waiter.send(result).await;
                        }
                    }
                }
                #[cfg(any(target_os = "linux", target_os = "macos", windows))]
                Order::Drive(fuse, target, rx) => self.spawn(fuse, target, rx),
                Order::List(answer) => {
                    let drives =
                        mounts.values().filter_map(|(_, drive)| drive.clone());
                    answer.send(drives.collect()).await?;
                }
                Order::Release(selector, answer) => {
                    let found = mounts.iter().find_map(|(id, (_, drive))| {
                        let (drive, _) = drive.as_ref()?;
                        let matches = match &selector {
                            ReleaseDrive::Resource(name) => {
                                &drive.resource == name || &drive.id == name
                            }
                            #[cfg(windows)]
                            ReleaseDrive::Letter(letter) => {
                                drive.target.as_bytes() == [*letter, b':']
                            }
                        };
                        matches.then_some(*id)
                    });
                    if let Some(id) = found {
                        if let Some(waiters) = releasing.get_mut(&id) {
                            waiters.push(answer);
                        } else if hand.is_some() {
                            answer.send(Err(ErrorKind::ResourceBusy)).await?;
                        } else if let Some((stop, _)) = mounts.get_mut(&id)
                            && let Some(stop) = stop.take()
                        {
                            releasing.insert(id, alloc::vec![answer]);
                            stop.close().await?;
                        }
                    } else {
                        answer.send(Ok(false)).await?;
                    }
                }
                Order::Hand(answer) if hand.is_some() => {
                    answer.send(Vec::new()).await?;
                }
                Order::Hand(answer) => {
                    let mut live = 0;
                    #[cfg(windows)]
                    let mut handed = Vec::new();
                    #[cfg(not(windows))]
                    let handed = Vec::new();
                    for (stop, drive) in mounts.values() {
                        if let (Some(stop), Some(drive)) = (stop, drive) {
                            stop.send(Ok(())).await?;
                            live += 1;
                            // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속
                            // 등 일체 연결이 끊기지 않게 하는 것을 포함한다."
                            // A drive of Windows ends at its stop, and the
                            // release that follows mounts it again.
                            cfg_select! {
                                windows => handed.push(drive.clone()),
                                _ => {
                                    let _ = drive;
                                }
                            }
                        }
                    }
                    hand = Some((answer, handed, live));
                }
                #[cfg(target_os = "linux")]
                Order::Handed(id, device, state) => {
                    if let Some((Some(stop), Some((drive, root)))) =
                        mounts.remove(&id)
                        && let Some((_, handed, live)) = &mut hand
                    {
                        stop.close().await?;
                        handed.push((drive, root, device, state));
                        *live -= 1;
                    }
                }
                #[cfg(target_os = "linux")]
                Order::Take(predecessor) => self.take(predecessor).await,
                Order::End(ended) => end = Some(ended),
                #[cfg(any(target_os = "linux", target_os = "macos", windows))]
                Order::Fault(line) => {
                    let _ = self.log.send(line).await;
                }
            }
            if changed
                && end.is_none()
                && let Some(drives) = drives
                && let Err(error) = drives().await
            {
                let line =
                    format!("failed to hand the change of the drives: {error}");
                let _ = self.log.send(line).await;
            }
            if let Some((answer, handed, _)) =
                hand.take_if(|(_, _, live)| *live == 0)
            {
                answer.send(handed).await?;
            }
        }
        let (drives, mounts): (Vec<_>, Vec<_>) = mounts
            .into_iter()
            .partition(|(_, (_, drive))| drive.is_some());
        let drives = drives
            .into_iter()
            .filter_map(|(_, (stop, _))| stop)
            .collect();
        let mut mounts = mounts
            .into_iter()
            .filter_map(|(id, (stop, _))| stop.map(|stop| (id, stop)))
            .collect();
        self.end(drives, Some(&mut mounts), &mut releasing).await?;
        if let Some(end) = end {
            end.close().await?;
        }
        self.end(mounts.into_values().collect(), None, &mut releasing)
            .await
    }

    /// Closes each of `stops` and serves the orders until each of them, and
    /// each one that opens meanwhile, has sent its end, closing the stop of
    /// each such one at its opening; while `mounts` stands, a mount that
    /// opens joins it and the stop of each of its mounts that ends of its
    /// own closes. Each listing and each hand answers none.
    async fn end(
        &self,
        stops: Vec<TypedTx<Result<()>>>,
        mut mounts: Option<&mut BTreeMap<RawFd, TypedTx<Result<()>>>>,
        releasing: &mut BTreeMap<RawFd, Vec<ReleaseReply>>,
    ) -> Result<()> {
        let mut live = stops.len() + releasing.len();
        for stop in stops {
            stop.close().await?;
        }
        while live > 0 {
            match self.queue.rx.next().await? {
                Some(Order::Open(id, stop, drive)) => {
                    match (&mut mounts, drive) {
                        (Some(mounts), None) => {
                            mounts.insert(id, stop);
                        }
                        _ => {
                            live += 1;
                            stop.close().await?;
                        }
                    }
                }
                Some(Order::Shut(id, fault)) => {
                    if let Some(waiters) = releasing.remove(&id) {
                        let result = fault.map_or(Ok(true), Err);
                        for waiter in waiters {
                            let _ = waiter.send(result).await;
                        }
                    }
                    match mounts.as_mut().and_then(|mounts| mounts.remove(&id))
                    {
                        Some(stop) => stop.close().await?,
                        None => live -= 1,
                    }
                }
                #[cfg(any(target_os = "linux", target_os = "macos", windows))]
                Some(Order::Drive(fuse, target, rx)) => {
                    self.spawn(fuse, target, rx)
                }
                #[cfg(target_os = "macos")]
                Some(Order::Ready(_, answer)) => {
                    let _ = answer.send(Err(ErrorKind::ConnectionAborted)).await;
                }
                Some(Order::List(answer)) => answer.send(Vec::new()).await?,
                Some(Order::Release(_, answer)) => {
                    answer.send(Ok(false)).await?
                }
                Some(Order::Hand(answer)) => answer.send(Vec::new()).await?,
                #[cfg(target_os = "linux")]
                Some(Order::Handed(..)) => {}
                #[cfg(target_os = "linux")]
                Some(Order::Take(predecessor)) => predecessor.close().await?,
                Some(Order::End(ended)) => ended.close().await?,
                #[cfg(any(target_os = "linux", target_os = "macos", windows))]
                Some(Order::Fault(line)) => {
                    let _ = self.log.send(line).await;
                }
                None => {}
            }
        }
        Ok(())
    }

    /// Serves one mount for the request `handle`: the sending end of its new
    /// stop pipe goes to the owner on `queue` under the descriptor of its
    /// receiver, the mount runs beside one read of the receiver, and its end
    /// reaches the owner, whose close of the stop end lets that read run to
    /// its end; only then the receiver closes, so the descriptor names one
    /// mount at a time and every read of a stop pipe ends before its close.
    /// `answer` answers each message of the mount, an FS-over-WebSocket
    /// command or an NVMe-over-WebSocket command, with the count of its
    /// bytes the socket still holds behind it.
    async fn serve<A, O>(
        handle: HttpHandle,
        queue: TypedTx<Option<Order>, RawFd>,
        mut answer: A,
    ) -> Result<HttpResponse>
    where
        A: AsyncFnMut(
            &mut Controller,
            &Rc<Vec<u8>>,
            u64,
            &mut Vec<u8>,
            &TypedTx<Option<Order>, RawFd>,
        ) -> Result<O>,
        O: Answered,
    {
        let Pipe2 { rx, tx } = pipe::pipe2(STOP).await?;
        let id = rx.as_raw_fd();
        queue.send(Some(Order::Open(id, tx, None))).await?;
        let (served, shut) = {
            let mut stopped = pin!(rx.next().fuse());
            let (stop, answer) = (stopped.as_mut(), &mut answer);
            let served = match O::LEAD {
                true => Self::mount_lead(handle, stop, &queue, answer).await,
                false => Self::mount(handle, stop, &queue, answer).await,
            };
            let shut = queue.send(Some(Order::Shut(id, None))).await;
            if !stopped.is_terminated() {
                let _ = stopped.await; // the stop itself: a closed end
            }
            (served, shut)
        };
        let closed = rx.close().await;
        shut.and(closed).and(served)
    }

    /// Upgrades `handle` to a WebSocket and answers each command of its
    /// messages with its completion until the mount driver sends its closing
    /// frame or `stopped`, the read of the stop pipe, ends; at the stop the
    /// closing frame leaves through the sender while the read of the next
    /// frame runs on to its end, the answer of the driver or the end of its
    /// connection, so every eDMA read of the mount ends before its socket
    /// closes; two completion buffers take turns, the answer of each command
    /// leaving beside the read and the work of the next one, the one read
    /// waits beside every frame, and each command goes to `answer` with the
    /// `Controller` of the mount, which holds the file of its last write
    /// until the mount ends, and the owner on `queue`; a message longer than
    /// `O::WHOLE` goes as its command entry with the count of its bytes the
    /// socket still holds. An Err of a read, an answer, a send or the closing
    /// frame ends the mount: the Read or Write of an answer that met it takes
    /// its `EIO` answer through `Answered::fault`, the `Controller` closes,
    /// the eDMA `shutdown` of wasm-direct-core ends the connection, so the
    /// driver meets the end of its link at once, and the mount answers that
    /// Err.
    async fn mount<A, O, S>(
        handle: HttpHandle,
        mut stopped: Pin<&mut S>,
        queue: &TypedTx<Option<Order>, RawFd>,
        answer: &mut A,
    ) -> Result<HttpResponse>
    where
        A: AsyncFnMut(
            &mut Controller,
            &Rc<Vec<u8>>,
            u64,
            &mut Vec<u8>,
            &TypedTx<Option<Order>, RawFd>,
        ) -> Result<O>,
        O: Answered,
        S: Future,
    {
        let fd = handle.as_raw_fd();
        let mut socket = handle.upgrade_ws().await?;
        let mut controller = Controller::default();
        let served = {
            let (_frames, sender) = socket.split();
            let (mut completion, mut sending) = (Vec::new(), Vec::new());
            let mut head = Vec::new();
            let mut splice = None;
            let served = loop {
                // 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은
                // 로컬에서의 벤치마킹 시 각각 H/W 성능과 드라이버 성능을
                // 거의 동일하게 최대한 낼 수 있어야 하며"
                // The answer of each command leaves first, ahead of the read
                // of the next one, and its work runs alone in its order.
                let mut next = pin!(Self::frame(fd, O::WHOLE, &mut head));
                let (written, stop) = (&mut completion, stopped.as_mut());
                let (held, answer) = (&mut controller, &mut *answer);
                let reading = next.as_mut();
                let event = async move {
                    match select(reading, stop).await {
                        Either::Left((Ok(Some((bytes, left))), _)) => {
                            let bytes = Rc::new(bytes);
                            written.clear();
                            let answered =
                                answer(held, &bytes, left, written, queue);
                            let answered = answered.await;
                            if answered.is_err() {
                                written.clear();
                                O::fault(&bytes, written);
                            }
                            Either::Left(Some(answered))
                        }
                        Either::Left((Ok(None), _)) => Either::Left(None),
                        Either::Left((Err(error), _)) => {
                            Either::Left(Some(Err(error)))
                        }
                        Either::Right((_, next)) => Either::Right(next),
                    }
                };
                let send = async {
                    if sending.is_empty() {
                        return Ok(());
                    }
                    match splice.take() {
                        Some(splice) => {
                            Self::splice(fd, splice, &sending).await
                        }
                        None => {
                            let frame = WebSocketFrame::new(BINARY, &sending);
                            sender.send(frame).await
                        }
                    }
                };
                let (sent, event) = join(send, event).await;
                if sent.is_err() {
                    completion.clear();
                    break sent;
                }
                sending.clear();
                match event {
                    Either::Left(Some(Err(error))) => break Err(error),
                    Either::Left(Some(Ok(answered))) => {
                        splice = answered.splice();
                        mem::swap(&mut completion, &mut sending);
                    }
                    Either::Left(None) => break Ok(()),
                    Either::Right(next) => {
                        let closing = WebSocketFrame::new(CLOSE, &[]);
                        let closing = sender.send(closing).await;
                        let _ = next.await; // the answer or the end
                        break closing;
                    }
                }
            };
            // The `EIO` answer of the Read or Write whose answer met the Err
            // leaves after the loop, so the loop awaits only what the frozen
            // form awaits.
            match served {
                Err(error) if !completion.is_empty() => {
                    let fault = WebSocketFrame::new(BINARY, &completion);
                    sender.send(fault).await.and(Err(error))
                }
                served => served,
            }
        };
        let closed = controller.close().await;
        match served {
            Ok(()) => closed.and(socket.close().await),
            Err(error) => {
                let shut = socket::shutdown(fd).await;
                closed.and(shut).and(Err(error))
            }
        }
    }

    // 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의 벤치마킹
    // 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게 최대한 낼 수 있어야
    // 하며"
    /// Answers the messages of an FS-over-WebSocket mount as `mount` answers
    /// them, apart from a read of a file: its completion leads the bytes of
    /// its splice through `lead`, and that answer leaves ahead of the work of
    /// the next command, which may close the file; `mount` keeps the form of
    /// the NVMe-over-WebSocket drive. An Err ends the mount as it ends
    /// `mount`: the `EIO` answer of the Read or Write in flight, the close of
    /// the `Controller`, the eDMA `shutdown` of the connection, then that Err.
    async fn mount_lead<A, O, S>(
        handle: HttpHandle,
        mut stopped: Pin<&mut S>,
        queue: &TypedTx<Option<Order>, RawFd>,
        answer: &mut A,
    ) -> Result<HttpResponse>
    where
        A: AsyncFnMut(
            &mut Controller,
            &Rc<Vec<u8>>,
            u64,
            &mut Vec<u8>,
            &TypedTx<Option<Order>, RawFd>,
        ) -> Result<O>,
        O: Answered,
        S: Future,
    {
        let fd = handle.as_raw_fd();
        let mut socket = handle.upgrade_ws().await?;
        let mut controller = Controller::default();
        let kept = pipe::pipe2::<u8>(PIPE).await?;
        let served = {
            let (_frames, sender) = socket.split();
            let (mut completion, mut sending) = (Vec::new(), Vec::new());
            let mut head = Vec::new();
            let mut splice = None;
            let served = loop {
                // 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은
                // 로컬에서의 벤치마킹 시 각각 H/W 성능과 드라이버 성능을
                // 거의 동일하게 최대한 낼 수 있어야 하며"
                // The answer of each command leaves beside the read of the
                // next one, and the work of that one runs in its order.
                let mut next = pin!(Self::frame(fd, O::WHOLE, &mut head));
                let (written, stop) = (&mut completion, stopped.as_mut());
                let (held, answer) = (&mut controller, &mut *answer);
                let reading = next.as_mut();
                let selecting = async move {
                    match select(reading, stop).await {
                        Either::Left((read, _)) => Either::Left(read),
                        Either::Right((_, next)) => Either::Right(next),
                    }
                };
                let answering = move |selected: Either<Frame, _>| async move {
                    match selected {
                        Either::Left(Ok(Some((bytes, left)))) => {
                            let bytes = Rc::new(bytes);
                            written.clear();
                            let answered =
                                answer(held, &bytes, left, written, queue);
                            let answered = answered.await;
                            if answered.is_err() {
                                written.clear();
                                O::fault(&bytes, written);
                            }
                            Either::Left(Some(answered))
                        }
                        Either::Left(Ok(None)) => Either::Left(None),
                        Either::Left(Err(error)) => {
                            Either::Left(Some(Err(error)))
                        }
                        Either::Right(next) => Either::Right(next),
                    }
                };
                // A read of a file leaves before the next work, which may
                // close that file, while the frame of that work arrives.
                let ahead = splice.is_none();
                let send = async {
                    if sending.is_empty() {
                        return Ok(());
                    }
                    match splice.take() {
                        Some(splice) => {
                            Self::lead(fd, splice, &sending, &kept).await
                        }
                        None => {
                            let frame = WebSocketFrame::new(BINARY, &sending);
                            sender.send(frame).await
                        }
                    }
                };
                let (sent, event) = match ahead {
                    true => {
                        let event = async { answering(selecting.await).await };
                        join(send, event).await
                    }
                    false => {
                        let (sent, selected) = join(send, selecting).await;
                        (sent, answering(selected).await)
                    }
                };
                if sent.is_err() {
                    completion.clear();
                    break sent;
                }
                sending.clear();
                match event {
                    Either::Left(Some(Err(error))) => break Err(error),
                    Either::Left(Some(Ok(answered))) => {
                        splice = answered.splice();
                        mem::swap(&mut completion, &mut sending);
                    }
                    Either::Left(None) => break Ok(()),
                    Either::Right(next) => {
                        let closing = WebSocketFrame::new(CLOSE, &[]);
                        let closing = sender.send(closing).await;
                        let _ = next.await; // the answer or the end
                        break closing;
                    }
                }
            };
            // The `EIO` answer of the Read or Write whose answer met the Err
            // leaves after the loop, so the loop awaits only what the frozen
            // form awaits.
            match served {
                Err(error) if !completion.is_empty() => {
                    let fault = WebSocketFrame::new(BINARY, &completion);
                    sender.send(fault).await.and(Err(error))
                }
                served => served,
            }
        };
        let closed = controller.close().await;
        match served {
            Ok(()) => closed.and(socket.close().await),
            Err(error) => {
                let shut = socket::shutdown(fd).await;
                closed.and(shut).and(Err(error))
            }
        }
    }

    // 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의 벤치마킹
    // 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게 최대한 낼 수 있어야
    // 하며"
    /// Reads the next frame of the mount driver on the socket `fd` as
    /// `Link` of wasm-direct-fs-driver sends it, RFC 6455 clause 5.2 with
    /// the payload as it stands, through the eDMA `recv` and
    /// `recv_buf_exact` of wasm-direct-core, since `WebSocketHandle` of
    /// wasm-direct-http reads a frame only into a payload it holds: a final
    /// binary message answers its payload and zero, one longer than `whole`
    /// its command entry and the count of the bytes the socket still holds
    /// behind it; the closing frame and the end of the connection answer
    /// `None`, and a frame of another kind answers `ConnectionAborted`.
    async fn frame(fd: RawFd, whole: usize, head: &mut Vec<u8>) -> Frame {
        head.clear();
        match socket::recv(fd, head, HEAD, false).await? {
            0 => return Ok(None),
            read if read != HEAD => {
                ::wasm_direct_core::error::bail!(
                    ConnectionAborted,
                    "a head cut"
                );
            }
            _ => {}
        }
        let length = match head[1] & LENGTH {
            LENGTH_16 => {
                let mut length = [0; size_of::<u16>()];
                socket::recv_buf_exact(fd, &mut length).await?;
                usize::from(u16::from_be_bytes(length))
            }
            LENGTH_64 => {
                let mut length = [0; size_of::<u64>()];
                socket::recv_buf_exact(fd, &mut length).await?;
                u64::from_be_bytes(length).to_usize_or_max()
            }
            length => usize::from(length),
        };
        let read = match length > whole {
            true => ENTRY,
            false => length,
        };
        let mut payload = Vec::new();
        Self::payload(fd, &mut payload, read).await?;
        match head[0] {
            FINAL_BINARY => Ok(Some((payload, (length - read).to_u64()))),
            FINAL_CLOSE => Ok(None),
            first => ::wasm_direct_core::error::bail!(
                ConnectionAborted,
                "a frame of the first byte {first:#x}"
            ),
        }
    }

    /// Appends the `length` bytes of a payload on the socket `fd` to
    /// `payload` through the eDMA `recv` of a full read, each read at most
    /// `CHUNK` bytes and answered once they all arrive, so a message of one
    /// command wakes its frame once and `payload` grows by at most `CHUNK`
    /// bytes whatever length a head names; an end of the connection inside
    /// them answers `ConnectionAborted`.
    async fn payload(
        fd: RawFd,
        payload: &mut Vec<u8>,
        length: usize,
    ) -> Result<()> {
        let end = payload.len().saturating_add(length);
        while payload.len() < end {
            let rest = (end - payload.len()).to_u64().min(CHUNK);
            if socket::recv(fd, payload, rest, false).await? == u64::MIN {
                ::wasm_direct_core::error::bail!(
                    ConnectionAborted,
                    "a message of {length} bytes ended"
                );
            }
        }
        Ok(())
    }

    // 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의 벤치마킹
    // 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게 최대한 낼 수 있어야
    // 하며"
    /// Sends on the socket `fd` one final binary message of the blocks
    /// `splice` names and `tail` behind them: its head as RFC 6455 clause
    /// 5.2 frames a message of the server, which `WebSocketFrame` of
    /// wasm-direct-http writes only with a payload it holds, through the
    /// eDMA `send_exact`, the blocks from the page cache of the device to
    /// the socket inside the kernel through the eDMA splice `copy_piped` of
    /// wasm-direct-core, and `tail` through the eDMA `send_exact`, which
    /// pushes the last bytes of the splice; a device that ends inside those
    /// blocks answers `UnexpectedEof`, since the message then stands short
    /// of its head.
    async fn splice(
        fd: RawFd,
        (device, offset, count): Splice,
        tail: &[u8],
    ) -> Result<()> {
        let length = count.saturating_add(tail.len().to_u64());
        let room = HEAD.to_usize_or_max() + size_of::<u64>();
        let mut head = Vec::with_capacity(room);
        head.push(FINAL_BINARY);
        match u16::try_from(length) {
            Ok(short) => {
                head.push(LENGTH_16);
                head.extend_from_slice(&short.to_be_bytes());
            }
            Err(_) => {
                head.push(LENGTH_64);
                head.extend_from_slice(&length.to_be_bytes());
            }
        }
        socket::send_exact(&head[..], fd).await?;
        let spliced =
            pipe::copy_piped(device, offset, fd, STREAM, count).await?;
        if spliced != count {
            ::wasm_direct_core::error::bail!(
                UnexpectedEof,
                "{spliced} of {count} bytes spliced"
            );
        }
        socket::send_exact(tail, fd).await
    }

    // 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의 벤치마킹
    // 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게 최대한 낼 수 있어야
    // 하며"
    /// Sends on the socket `fd` one final binary message of `lead` and the
    /// blocks `splice` names behind it, as an FS-over-WebSocket read
    /// answers: its head and `lead` through the eDMA `send_exact`, the
    /// blocks up to their last byte from the page cache of the device into
    /// the pipe `kept` the mount holds for its life and from that pipe to the
    /// socket inside the kernel through the eDMA `splice` of
    /// wasm-direct-core, each splice at its first progress, and that last
    /// byte, read through the eDMA `pread`, through the eDMA `send_exact`,
    /// which pushes the bytes the splices leave behind; a device that ends
    /// inside those blocks answers `UnexpectedEof` and a socket that ends
    /// inside them `ConnectionAborted`, since the message then stands short
    /// of its head and the mount ends with its pipe.
    async fn lead(
        fd: RawFd,
        (device, offset, count): Splice,
        lead: &[u8],
        kept: &TypedPipe2<u8>,
    ) -> Result<()> {
        let length = count.saturating_add(lead.len().to_u64());
        let last = count.min(1);
        let count = count.saturating_sub(last);
        let room = HEAD.to_usize_or_max() + size_of::<u64>() + lead.len();
        let mut head = Vec::with_capacity(room);
        head.push(FINAL_BINARY);
        match u16::try_from(length) {
            Ok(short) if short < u16::from(LENGTH_16) => {
                head.push(short.to_be_bytes()[1]);
            }
            Ok(short) => {
                head.push(LENGTH_16);
                head.extend_from_slice(&short.to_be_bytes());
            }
            Err(_) => {
                head.push(LENGTH_64);
                head.extend_from_slice(&length.to_be_bytes());
            }
        }
        head.extend_from_slice(lead);
        socket::send_exact(&head[..], fd).await?;
        let (tx, rx) = (kept.tx.as_raw_fd(), kept.rx.as_raw_fd());
        let mut done = u64::MIN;
        while done < count {
            let (at, rest) =
                (offset.saturating_add_unsigned(done), count - done);
            let piped =
                pipe::splice(device, at, tx, STREAM, rest, true).await?;
            if piped == u64::MIN {
                ::wasm_direct_core::error::bail!(
                    UnexpectedEof,
                    "{done} of {count} bytes spliced"
                );
            }
            let mut sent = u64::MIN;
            while sent < piped {
                let rest = piped - sent;
                match pipe::splice(rx, STREAM, fd, STREAM, rest, true).await? {
                    u64::MIN => ::wasm_direct_core::error::bail!(
                        ConnectionAborted,
                        "{done} of {count} bytes spliced"
                    ),
                    spliced => sent = sent.saturating_add(spliced),
                }
            }
            done = done.saturating_add(piped);
        }
        if last == 0 {
            return Ok(());
        }
        let (at, mut byte) =
            (offset.saturating_add_unsigned(count), Vec::<u8>::new());
        let read = pipe::pread(device, at, &mut byte, last, false).await?;
        if read != last {
            ::wasm_direct_core::error::bail!(
                UnexpectedEof,
                "{read} of {last} bytes read"
            );
        }
        socket::send_exact(&byte[..], fd).await
    }

    // 교시: "또한, 파일시스템에서 마운트가능한 디렉토리 및 장치는 우측 탭에
    // '열기' 뿐만 아니라 '마운트' 버튼도 추가한다." and "모든 마운트 버튼은
    // 현재 로컬 컨트롤러에 대한 마운트여야 한다." and "내가 보는 화면에선 모든
    // 기능이 정상 작동하고, 모두 즉각 반응하고"
    /// Answers the request `handle` in JSON: a `POST` with the console
    /// `Mount` of the drive of the resource of its query, a `GET` with the
    /// console `Mount` of every live drive; a fault answers its status.
    async fn drives(
        handle: HttpHandle,
        queue: TypedTx<Option<Order>, RawFd>,
    ) -> Result<HttpResponse> {
        let body = async {
            match *handle.method() {
                HttpMethod::POST => {
                    Self::start(&handle, &queue).await?.to_json_bytes().await
                }
                HttpMethod::DELETE => {
                    let Release { resource } = handle.query()?;
                    let released =
                        Self::release(&queue, ReleaseDrive::Resource(resource))
                            .await?;
                    released.to_json_bytes().await
                }
                _ => {
                    let drives = Self::list(&queue).await?.into_iter();
                    #[cfg(target_os = "macos")]
                    let drives = drives
                        .filter(|(drive, _)| drive.state == MountState::MOUNTED);
                    let drives: Vec<_> =
                        drives.map(|(drive, _)| drive).collect();
                    drives.to_json_bytes().await
                }
            }
        };
        let body = match body.await {
            Ok(body) => body,
            Err(error) => return Http::fault(handle, error).await,
        };
        let mut response = Http::ok(handle).await?;
        response.append_header(CONTENT_TYPE, JSON);
        response.body(body).await
    }

    // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로 컨트롤러를
    // 무중단 배포하라." and "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체
    // 연결이 끊기지 않게 하는 것을 포함한다."
    /// Answers the request `handle` of the release that follows in JSON: the
    /// owner on `queue` hands each live drive over and answers the console
    /// `Mount`, the root of the volume, the /dev/fuse descriptor and the
    /// state of each drive that handed; then the root owner takes the
    /// outcome `Ok(())` through `root`, so this controller ends as at its
    /// stop. A fault answers its status, and the controller serves on.
    async fn hand(
        handle: HttpHandle,
        queue: TypedTx<Option<Order>, RawFd>,
        root: TypedTx<Result<()>, RawFd>,
    ) -> Result<HttpResponse> {
        let handed = Self::ask(&queue, Order::Hand).await;
        let body = match handed {
            Ok(handed) => handed.to_json_bytes().await,
            Err(error) => Err(error),
        };
        let body = match body {
            Ok(body) => body,
            Err(error) => return Http::fault(handle, error).await,
        };
        let mut response = Http::ok(handle).await?;
        response.append_header(CONTENT_TYPE, JSON);
        let response = response.body(body).await?;
        root.send(Ok(())).await?;
        Ok(response)
    }

    /// Hands the owner on `queue` a listing and waits on the eDMA recv of a
    /// pipe of its own for the console `Mount` and the root of the volume of
    /// every live drive.
    async fn list(
        queue: &TypedTx<Option<Order>, RawFd>,
    ) -> Result<Vec<(Drive, String)>> {
        Self::ask(queue, Order::List).await
    }

    /// Hands the owner on `queue` the release of the drive that `resource`
    /// names, on the detached sending end of a pipe of its own, and waits on
    /// the eDMA recv of that pipe for whether it stood.
    async fn release(
        queue: &TypedTx<Option<Order>, RawFd>,
        drive: ReleaseDrive,
    ) -> Result<bool> {
        let pipe = pipe::pipe2(ANSWER).await?;
        let answer = pipe.tx.detach();
        let outcome = async {
            queue.send(Some(Order::Release(drive, answer))).await?;
            pipe.rx.next().await?.map_err(Into::into)
        };
        let outcome = outcome.await;
        pipe.rx.close().await?;
        pipe.tx.close().await?;
        outcome
    }

    /// Hands the owner on `queue` the order `order` makes of the detached
    /// sending end of a pipe of its own and waits on the eDMA recv of that
    /// pipe for its one answer.
    async fn ask<T>(
        queue: &TypedTx<Option<Order>, RawFd>,
        order: impl FnOnce(TypedTx<T, RawFd>) -> Order,
    ) -> Result<T>
    where
        T: Send + Unpin,
    {
        let pipe = pipe::pipe2(ANSWER).await?;
        let answer = pipe.tx.detach();
        let outcome = async {
            queue.send(Some(order(answer))).await?;
            pipe.rx.next().await
        };
        let outcome = outcome.await;
        pipe.rx.close().await?;
        pipe.tx.close().await?;
        outcome
    }
}

cfg_select! {
    target_os = "linux" => {
        use alloc::string::ToString;
        use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

        use serde::Deserialize;
        use wasm_direct_capacity::{disk::Disk, volume::Volume};
        use wasm_direct_console::mount_state::MountState;
        use wasm_direct_core::{
            RuntimeBuilder, builtins,
            default::TryDefault,
            error::{Error, bail},
            fd::{FromRawFd, IntoRawFd, OwnedFd},
            fs::{DIR_MODE, File, FileOptions},
            pipe::TypedRx,
            runtime,
            serde::BytesDeserialize,
            sys::device::nvme::{cqueue::Entry as Completion, squeue::Entry},
            thread::pool::{PoolBuilder, ThreadArgs},
            zerocopy::{FromBytes, IntoBytes},
        };
        use wasm_direct_fs_driver::{fuse::Fuse, link::Link};
        use wasm_direct_host::mounts::Mounts;
        use wasm_direct_http::HttpClient;
        use wasm_direct_nvme_target::{namespace::Namespace, tcp::Target};

        use self::consts::{
            ASKS, ATTACH, BLOCK_SHIFT, CONTROLLERS, CURRENT, DATA_LENGTH,
            DELETE, FABRICS, GID, HANDOVER, HEX, INSTANCE,
            INTERNAL, LARGE, LINKS, LOCAL, LOGICAL_BLOCKS, NAMESPACE, NODE,
            NQN, PAGE, PARENT, REPLIES, RESOURCE, RUN, SLASH,
            SPLICE, STATUS, TARGET, THREADS, UID, UNHELD, WRITE,
        };

        /// One command of a block drive on its pipe2 queue: the buffer of
        /// the answer of the NVMe host with the command entry and its
        /// in-capsule data behind its head, the length of that head, which
        /// the data and completion entry of the answer extend in place of
        /// the command, the sending end of the pipe that buffer takes back,
        /// and the connection of the NVMe host beside the bytes of the data
        /// of a Write still on it, zero for a Read.
        type Ask = (
            Vec<u8>,
            usize,
            TypedTx<Result<Vec<u8>>, RawFd>,
            Option<(RawFd, u64)>,
        );

        /// The answer pipe of one connection of the NVMe host to a block
        /// drive, made at its first command.
        type Reply = Option<TypedPipe2<Result<Vec<u8>>>>;

        /// The state of one connection of the NVMe host to a block drive:
        /// its answer pipe and the queue of the relay of its own `Link`,
        /// both made at its first command.
        type Queue = (Reply, Option<TypedTx<Ask>>);

        /// The query of a drive: the UUID of the resource it mounts, and for
        /// a resource of another machine the key of that machine in the
        /// network of the account and the mount point of the volume there.
        #[derive(Deserialize)]
        struct Query {
            peer: Option<String>,
            resource: String,
            root: Option<String>,
        }

        /// What the drive owner of a drive takes on its worker: the drive and
        /// its directory, the receiving end of its stop pipe, the queue of
        /// the mount owner, and the reply pipe of the outcome of its serve.
        struct Owned {
            fuse: Fuse,
            point: String,
            rx: TypedRx<Result<()>>,
            queue: TypedTx<Option<Order>, RawFd>,
            ends: TypedTx<Result<()>>,
        }

        /// What the read owner of a mount takes on its worker: the receiving
        /// end of its asks, each the message of a read with the buffer of its
        /// completion or `None`, the close of its held file; the sending end
        /// of its answers; the queue of the mount owner; and the reply pipe
        /// of its outcome.
        struct Far {
            asks: TypedRx<Option<(Vec<u8>, Vec<u8>)>>,
            answers: TypedTx<(Vec<u8>, Result<Lead>)>,
            queue: TypedTx<Option<Order>, RawFd>,
            ends: TypedTx<Result<()>>,
            runtime: Option<String>,
        }

        impl Mount {
            // 교시: "Linux 에서는 gvfs 를 우선 사용하되 없으면 /run (root)
            // 혹은 /run/user/<uid> (user) 등에서 적절한 하위 디렉토리 구성을
            // 하여 마운트하라." and "이 UUID 는 마운트 시의 디렉토리명 등
            // 충돌이 발생하지 않아야 하는 모든 곳에 사용하되, 별칭이나
            // human-readable UI/UX 등 표현법과는 구분하라." and "마운트 시
            // 드라이브 심볼 "D:" 등은 내 입장에서 편리하게 사용할 수 있는
            // 형태를 의미한다."
            /// Mounts the volume of the machine whose UUID the query of
            /// `handle` names at the directory of that UUID under the run
            /// directory of the user, through a `Fuse` drive linked to
            /// `GET /v1/mount` of this controller, and hands its work to the
            /// owner on `queue`; a query that names a peer and the mount
            /// point of a volume of its machine links the drive to
            /// `GET /v1/mount` of that machine in the network of the account
            /// instead, and a peer without a mount point answers `NotFound`;
            /// a resource that stands mounted answers its live drive, and a
            /// resource outside the volumes goes to `attach` as an empty
            /// disk.
            async fn start(
                handle: &HttpHandle,
                queue: &TypedTx<Option<Order>, RawFd>,
            ) -> Result<Drive> {
                let Query {
                    peer,
                    resource,
                    root,
                } = handle.query()?;
                let drives = Self::list(queue).await?;
                if let Some((drive, _)) = drives
                    .into_iter()
                    .find(|(drive, _)| drive.resource == resource)
                {
                    return Ok(drive);
                }
                let point = match (peer.as_ref(), root) {
                    (Some(_), Some(root)) => root,
                    (Some(_), None) => {
                        return Self::attach(resource, *queue, None, peer)
                            .await;
                    }
                    (None, _) => {
                        let volumes = Volume::list().await?;
                        let Some(volume) = volumes
                            .iter()
                            .find(|volume| volume.uuid() == resource)
                        else {
                            return Self::attach(resource, *queue, None, None)
                                .await;
                        };
                        String::from(volume.mount_point())
                    }
                };
                let root = format!("{}/", point.trim_end_matches('/'));
                let address = Self::address(peer.as_deref())?;
                let (target, owner) = Self::target(&resource).await?;
                let drive = Drive {
                    id: resource.clone(),
                    path: String::new(),
                    peer,
                    resource,
                    state: MountState::MOUNTED,
                    target,
                };
                let Pipe2 { rx, tx } = pipe::pipe2(STOP).await?;
                let id = rx.as_raw_fd();
                let open =
                    Order::Open(id, tx, Some((drive.clone(), root.clone())));
                queue.send(Some(open)).await?;
                let point = PathBuf::try_from(drive.target.as_str())?;
                let mounted = async {
                    builtins::fs::mkdir(&point, DIR_MODE, true).await?;
                    let link = Link::open(address).await;
                    let fuse = async {
                        Fuse::mount(link?, &root, &drive.target, owner).await
                    };
                    let fuse = fuse.await;
                    if fuse.is_err() {
                        builtins::fs::rmdir(&point).await?;
                    }
                    fuse
                };
                let order = match mounted.await {
                    Ok(fuse) => {
                        #[cfg(feature = "update")]
                        if let Err(error) = Self::inherit(fuse.as_raw_fd()) {
                            let line =
                                format!("failed to hand the drive on: {error}");
                            let _ = queue.send(Some(Order::Fault(line))).await;
                        }
                        Order::Drive(fuse, drive.target.clone(), rx)
                    }
                    Err(error) => {
                        let shut = queue.send(Some(Order::Shut(id, Some(*error.kind())))).await;
                        let _ = rx.next().await; // the stop itself: a closed end
                        rx.close().await?;
                        return shut.and(Err(error));
                    }
                };
                // A send that fails drops the order with its drive (core
                // pipe.rs:99-120), so the drive detaches and its directory
                // leaves here.
                if let Err(error) = queue.send(Some(order)).await {
                    let unmounted = Fuse::unmount(&drive.target);
                    let removed = builtins::fs::rmdir(&point).await;
                    return unmounted.and(removed).and(Err(error));
                }
                Ok(drive)
            }

            // 교시: "로컬이든 원격이든 리소스에 대한 모든 접근은 로컬
            // 컨트롤러를 통해야 한다."
            /// The mounts a drive links to: `LOCAL` of this controller, or the
            /// HTTP owner of the machine of `peer` in the network of the
            /// account, whose key outside that network answers `NotFound`.
            fn address(peer: Option<&str>) -> Result<SocketAddr> {
                let Some(key) = peer else {
                    return Ok(LOCAL);
                };
                cfg_select! {
                    feature = "vpn" => match crate::vpn::Vpn::peer(key) {
                        Some(address) => Ok(address),
                        None => bail!(NotFound, "peer {key}"),
                    },
                    _ => bail!(NotFound, "peer {key}"),
                }
            }

            // 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket
            // 만 허용하고, 예외는 없다." and "모든 마운트 버튼은 현재 로컬
            // 컨트롤러에 대한 마운트여야 한다." and "데몬셋 배포 환경에서는
            // 비어있는 디스크에 대한 NVMe-over-WebSocket 검증을 수행해야
            // 한다"
            /// Mounts the empty disk of the machine whose UUID is `resource`
            /// as the block device of an NVMe controller of the host of
            /// Linux: a `Target` of wasm-direct-nvme-target listens on the
            /// loopback address the identity of the disk names, a `Link`
            /// reaches `GET /v1/namespace` of this controller for that disk,
            /// and the work of `block` serves both, connects the host and
            /// answers the console `Mount` of the drive, `/dev/nvme<N>n1`,
            /// on a pipe of its own; with `instance`, the controller of the
            /// host the release before this one handed, the drive takes that
            /// controller, which connects again to the same address by itself,
            /// in place of the write of the Fabrics options. A disk of another
            /// UUID answers `NotFound`, and a fault ahead of that work closes
            /// what stands.
            async fn attach(
                resource: String,
                queue: TypedTx<Option<Order>, RawFd>,
                instance: Option<String>,
                peer: Option<String>,
            ) -> Result<Drive> {
                let devices = Self::devices().await?;
                // 교시: "데몬셋 배포 환경에서는 비어있는 디스크에 대한
                // NVMe-over-WebSocket 검증을 수행해야" An empty disk of
                // another machine of the account takes its namespace through
                // the HTTP owner of that machine in the network of the
                // account, its identity read from its UUID.
                let (root, id, at) = match &peer {
                    Some(key) => {
                        let digits = resource.replace('-', "");
                        let id = u128::from_str_radix(&digits, HEX)
                            .map_err(|_| ErrorKind::InvalidInput)?;
                        (String::new(), id, Self::address(Some(key))?)
                    }
                    None => {
                        let disks = Disk::list().await?;
                        let Some(disk) =
                            disks.iter().find(|disk| disk.uuid() == resource)
                        else {
                            bail!(NotFound, "resource {resource}");
                        };
                        (
                            devices.join(disk.name()).to_string(),
                            disk.id(),
                            LOCAL,
                        )
                    }
                };
                let Pipe2 { rx, tx } = pipe::pipe2(STOP).await?;
                let (network, port) = TARGET;
                let [low, middle, high, ..] = id.to_le_bytes();
                let ip = Ipv4Addr::new(network, high, middle, low);
                let address = SocketAddrV4::new(ip, port);
                let line = format!(
                    "{ATTACH},traddr={},trsvcid={},nqn={NQN}{resource}",
                    address.ip(),
                    address.port(),
                );
                let opened = async {
                    let target = Target::bind(SocketAddr::V4(address)).await?;
                    let route = format!("{RESOURCE}{resource}");
                    let link = Link::open_at(at, &route).await?;
                    let answer = pipe::pipe2(ANSWER).await?;
                    Ok((target, (link, route, at), answer))
                };
                let (
                    target,
                    link,
                    Pipe2 {
                        rx: attached,
                        tx: answer,
                    },
                ) = match opened.await {
                    Ok(opened) => opened,
                    Err(error) => {
                        let closed = rx.close().await;
                        return closed.and(tx.close().await).and(Err(error));
                    }
                };
                let drive = Drive {
                    id: resource.clone(),
                    path: String::new(),
                    peer,
                    resource,
                    state: MountState::MOUNTED,
                    target: String::new(),
                };
                let held = (drive, root, tx);
                runtime::spawn_local(async move {
                    let served = (target, link, line, instance, devices);
                    let ended =
                        Self::block(served, held, rx, queue, answer).await;
                    if let Err(error) = ended {
                        let line =
                            format!("failed to end a block drive: {error}");
                        let _ = queue.send(Some(Order::Fault(line))).await;
                    }
                });
                let drive = attached.next().await;
                attached.close().await?;
                drive?
            }

            // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
            // wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와
            // 같이 해당 작업담당자 task 를 전용으로 만들어 작업을 비동기
            // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다." and "제거
            // 과정엔 종료 과정이 당연히 포함된다."
            /// Runs a block drive in a work of its own: `target` serves the
            /// queues of the NVMe host, each queue carrying its commands over
            /// a `Link` of its own to the namespace at `route`, beside `link`,
            /// the link of the attach, which stands for the session, while
            /// one eDMA write of the Fabrics options `line` connects
            /// the host, or the host connects again by itself to the
            /// controller `instance` the release before this one handed; that
            /// instance names the console `Mount` of `held`, which goes to
            /// the owner on `queue` with the device node of the disk and the
            /// sending end of the stop pipe, and to `answer`. The read of
            /// `rx`, the stop pipe, ends the drive: at the stop one eDMA write
            /// to `delete_controller` ends the controller of the host while
            /// the target serves its last commands, and at the hand the
            /// controller stands for the release that follows, whose target
            /// takes the same address; then the target closes its socket
            /// ahead of the order that ends the drive, and the link and the
            /// pipes close. A fault ahead of the owner goes to `answer`.
            async fn block(
                (target, (link, route, at), line, instance, devices): (
                    Target,
                    (Link, String, SocketAddr),
                    String,
                    Option<String>,
                    PathBuf,
                ),
                (mut drive, root, stop): (Drive, String, TypedTx<Result<()>>),
                rx: TypedRx<Result<()>>,
                queue: TypedTx<Option<Order>, RawFd>,
                answer: TypedTx<Result<Drive>>,
            ) -> Result<()> {
                let id = rx.as_raw_fd();
                let address = at;
                let namespace =
                    async move |state: &mut Queue,
                                entry: &Entry,
                                at: usize,
                                read: &mut Vec<u8>,
                                into: Option<RawFd>| {
                        let route = (route.as_str(), address, queue);
                        Self::command(route, state, entry, at, read, into).await
                    };
                let (mut opened, mut handed) = (false, false);
                let ended = {
                    let mut stopped = pin!(rx.next().fuse());
                    let ended = {
                        let mut served = pin!(target.run(namespace));
                        let session = pin!(async {
                            let instance = match instance {
                                Some(instance) => instance,
                                None => {
                                    Self::fabrics(&devices.join(FABRICS), &line)
                                        .await?
                                }
                            };
                            let [head, tail] = NODE;
                            let name = format!("{head}{instance}{tail}");
                            drive.target = devices.join(&name).to_string();
                            let open = (drive.clone(), root);
                            let held = async {
                                queue
                                    .send(Some(Order::Open(
                                        id,
                                        stop,
                                        Some(open),
                                    )))
                                    .await?;
                                opened = true;
                                answer.send(Ok(drive)).await?;
                                // A message is the hand, a closed end the stop.
                                handed = stopped.as_mut().await.is_ok();
                                Ok(())
                            };
                            let held = held.await;
                            match handed {
                                true => held,
                                false => {
                                    held.and(Self::delete(&instance).await)
                                }
                            }
                        });
                        match select(served.as_mut(), session).await {
                            Either::Left((served, session)) => {
                                session.await.and(served)
                            }
                            Either::Right((ended, _)) => ended,
                        }
                    };
                    let ended = match (opened, ended) {
                        (false, Err(error)) => answer.send(Err(error)).await,
                        (_, ended) => ended,
                    };
                    let order = match handed {
                        true => Order::Handed(id, UNHELD, Vec::new()),
                        false => Order::Shut(id, ended.as_ref().err().map(|error| *error.kind())),
                    };
                    let shut = match opened {
                        true => queue.send(Some(order)).await,
                        false => Ok(()),
                    };
                    if !stopped.is_terminated() {
                        let _ = stopped.await; // the stop itself: a closed end
                    }
                    shut.and(ended)
                };
                let closed = async {
                    rx.close().await?;
                    link.close().await?;
                    answer.close().await
                };
                closed.await.and(ended)
            }

            // 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의
            // 벤치마킹 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게
            // 최대한 낼 수 있어야 하며"
            /// Carries each command of `asks`, the pipe2 queue of a block
            /// drive, over `link` to the namespace of its disk and hands the
            /// buffer of the command, its head extended by the answer, its
            /// data and completion entry, to the pipe the command names,
            /// until the queue closes: `carry` sends each command as it
            /// comes and puts it on a pipe2 queue of the commands in flight,
            /// and `answers` takes the answers of the link in that order, as
            /// the namespace of the disk answers each command in its order,
            /// so the commands of a connection of the host stand on its link
            /// together.
            async fn relay(link: &Link, asks: &TypedRx<Ask>) -> Result<()> {
                let Pipe2 { rx, tx } = pipe::pipe2(QUEUE).await?;
                let ended = {
                    let carried = pin!(Self::carry(link, asks, &tx));
                    let answered = pin!(Self::answers(link, &rx));
                    match select(carried, answered).await {
                        Either::Left((carried, _)) => carried,
                        Either::Right((answered, _)) => answered,
                    }
                };
                rx.close().await.and(tx.close().await).and(ended)
            }

            // 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의
            // 벤치마킹 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게
            // 최대한 낼 수 있어야 하며"
            /// Opens a `Link` of its own to the namespace at `route` for one
            /// connection of the NVMe host, the way NVMe/TCP gives each queue
            /// a connection of its own, and spawns its relay on the pipe2
            /// queue whose sending end it answers; the relay carries the
            /// commands of that queue until its sending end drops with the
            /// connection, then closes the link with its closing frame; a
            /// fault of that end goes to the owner on `owner`.
            async fn queue(
                route: &str,
                address: SocketAddr,
                owner: TypedTx<Option<Order>, RawFd>,
            ) -> Result<TypedTx<Ask>> {
                let link = Link::open_at(address, route).await?;
                let Pipe2 { rx, tx } = match pipe::pipe2(QUEUE).await {
                    Ok(pipe) => pipe,
                    Err(error) => return link.close().await.and(Err(error)),
                };
                runtime::spawn_local(async move {
                    let relayed = match Self::relay(&link, &rx).await {
                        Err(error)
                            if *error.kind() == ErrorKind::ConnectionReset =>
                        {
                            Ok(())
                        }
                        relayed => relayed,
                    };
                    let closed = rx.close().await.and(link.close().await);
                    if let Err(error) = closed.and(relayed) {
                        let line = format!(
                            "failed to end the link of a queue: {error}"
                        );
                        let _ = owner.send(Some(Order::Fault(line))).await;
                    }
                });
                Ok(tx)
            }

            /// Sends each command of `asks` over `link` and puts it on
            /// `flight`, the queue of the commands in flight; a command whose
            /// send fails takes that fault on the pipe it names. A Write
            /// that names the connection of the host goes through
            /// `Link::splice`, which moves the rest of its data from that
            /// connection to the link inside the kernel behind its head and
            /// the bytes of its buffer, which leave together from the room
            /// in front of the capsule.
            async fn carry(
                link: &Link,
                asks: &TypedRx<Ask>,
                flight: &TypedTx<Ask>,
            ) -> Result<()> {
                loop {
                    let (mut buffer, start, reply, into) = asks.next().await?;
                    let sent = match into {
                        Some((from, count @ 1..)) => {
                            let room = &mut buffer;
                            link.splice(room, start, from, count).await
                        }
                        _ => {
                            let message =
                                buffer.get(start..).unwrap_or_default();
                            link.send(message).await
                        }
                    };
                    match sent {
                        Ok(()) => {
                            flight.send((buffer, start, reply, into)).await?
                        }
                        Err(error) => reply.send(Err(error)).await?,
                    }
                }
            }

            /// Takes the answer of each command of `flight`, the queue of the
            /// commands in flight, from `link` and hands the buffer of the
            /// command, its head extended by the answer, to the pipe the
            /// command names; a Read that names the connection of the host
            /// takes its answer through `Link::forward`, which moves the head
            /// and as many bytes of the answer as that head names to that
            /// connection inside the kernel, and its buffer takes the rest of
            /// the bytes and the completion entry.
            async fn answers(link: &Link, flight: &TypedRx<Ask>) -> Result<()> {
                loop {
                    let (mut buffer, start, reply, into) =
                        flight.next().await?;
                    buffer.truncate(start);
                    let asked = match into {
                        Some((into, 0)) => {
                            let [at, end] = DATA_LENGTH;
                            let most = buffer
                                .get(at..end)
                                .and_then(|bytes| bytes.try_into().ok())
                                .map(u32::from_le_bytes);
                            let most = u64::from(most.unwrap_or(u32::MAX));
                            link.forward(into, &mut buffer, most).await
                        }
                        _ => link.receive(&mut buffer).await,
                    };
                    reply.send(asked.map(|()| buffer)).await?;
                }
            }

            // 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의
            // 벤치마킹 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게
            // 최대한 낼 수 있어야 하며"
            /// Answers the command `entry` of the NVMe host, whose capsule
            /// (the entry and its in-capsule data) `read` holds from `start`
            /// on as the target received it, through the relay of the link
            /// of its connection on `asks`, made at its first command: that
            /// capsule goes as one message from `read` itself, beside the
            /// sending end of `reply`, the answer pipe of
            /// the connection, whose eDMA recv takes `read` back with the
            /// bytes of a Read or an Identify and the completion entry from
            /// `start` on, so one buffer of the connection carries the
            /// command and its answer in place. The first command of the
            /// connection makes that pipe and each later one takes it again,
            /// while a fault of the pipe drops it through the eDMA close, so
            /// the next command makes a fresh one. A fault of the link, or
            /// an answer shorter than a completion entry, answers Internal
            /// Error with one warning line and `read` at `start`.
            /// For a Read, `into`, the connection of the host, goes beside
            /// the capsule, so the reader forwards the bytes of the answer
            /// straight to it and `read` takes back only the completion
            /// entry. For a Write, `into` names the connection with the rest
            /// of the bytes of its logical blocks on it, which goes beside
            /// the capsule with its count, so the reader moves them from the
            /// connection to the link inside the kernel. A command that finds
            /// no answer hands its fault line to the owner on `owner`.
            async fn command(
                (route, address, owner): (
                    &str,
                    SocketAddr,
                    TypedTx<Option<Order>, RawFd>,
                ),
                (reply, asks): &mut Queue,
                entry: &Entry,
                start: usize,
                read: &mut Vec<u8>,
                into: Option<RawFd>,
            ) -> Completion {
                let rest = match entry.opcode.bits() {
                    WRITE => {
                        let blocks = (entry.cdw12 & LOGICAL_BLOCKS) + 1;
                        let bytes = u64::from(blocks) << BLOCK_SHIFT;
                        let held = read.len().saturating_sub(start);
                        let held = held.saturating_sub(size_of::<Entry>());
                        bytes.saturating_sub(held.to_u64())
                    }
                    _ => 0,
                };
                let into = into.map(|into| (into, rest));
                let buffer = mem::take(read);
                let answered = async {
                    let pipe = match reply.take() {
                        Some(pipe) => pipe,
                        None => pipe::pipe2(ANSWER).await?,
                    };
                    let queue = match asks.take() {
                        Some(queue) => queue,
                        None => Self::queue(route, address, owner).await?,
                    };
                    queue.send((buffer, start, pipe.tx.detach(), into)).await?;
                    *asks = Some(queue);
                    let outcome = pipe.rx.next().await?;
                    *reply = Some(pipe);
                    outcome
                };
                let answered = answered.await.and_then(|mut answer| {
                    let tail = answer.get(start..).unwrap_or_default();
                    let Ok((bytes, completion)) =
                        Completion::read_from_suffix(tail)
                    else {
                        bail!(InvalidData, "an answer of {}", tail.len());
                    };
                    let end = start + bytes.len();
                    answer.truncate(end);
                    *read = answer;
                    Ok(completion)
                });
                match answered {
                    Ok(completion) => completion,
                    Err(error) => {
                        read.resize(start, 0);
                        let line = format!(
                            "failed to carry a command of a block drive: {error}"
                        );
                        let _ = owner.send(Some(Order::Fault(line))).await;
                        Completion {
                            cid: entry.cid,
                            status: INTERNAL,
                            ..Completion::default()
                        }
                    }
                }
            }

            /// Writes the Fabrics options `line` to `/dev/nvme-fabrics`
            /// through one eDMA write, which connects the NVMe host of Linux
            /// to the target the line names, and answers the instance of its
            /// controller from the one eDMA read of its answer,
            /// `instance=<N>,cntlid=<M>`.
            async fn fabrics(path: &PathBuf, line: &str) -> Result<String> {
                let options = FileOptions::default().read_write();
                let control = builtins::fs::open_file(path, options).await?;
                let fd = control.as_raw_fd();
                let mut answer = Vec::new();
                let count = line.len().to_u64();
                let connected = async {
                    pipe::write(line.as_bytes(), fd, count, false).await?;
                    pipe::read(fd, &mut answer, PAGE, true).await
                };
                let connected = connected.await;
                control.close().await?;
                connected?;
                let answer = String::from_utf8(answer)?;
                let instance = answer.strip_prefix(INSTANCE).and_then(|rest| {
                    rest.split(|digit: char| !digit.is_ascii_digit()).next()
                });
                let Some(instance) =
                    instance.filter(|digits| !digits.is_empty())
                else {
                    bail!(InvalidData, "an answer {answer:?}");
                };
                Ok(String::from(instance))
            }

            /// Ends the NVMe controller `instance` of the host through one
            /// eDMA write of `1` to its `delete_controller`, which answers
            /// once the host has shut it down and its block device has left.
            async fn delete(instance: &str) -> Result<()> {
                let [head, tail] = CONTROLLERS;
                let sysfs = Mounts::read().await?.sysfs()?;
                let path = sysfs.join(&format!("{head}{instance}{tail}"));
                let options = FileOptions::default().write_only();
                let control = builtins::fs::open_file(&path, options).await?;
                let count = DELETE.len().to_u64();
                let fd = control.as_raw_fd();
                let written = pipe::write(DELETE, fd, count, false).await;
                control.close().await.and(written.map(drop))
            }

            // 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket
            // 만 허용하고, 예외는 없다." and "데몬셋 배포 환경에서는
            // 비어있는 디스크에 대한 NVMe-over-WebSocket 검증을 수행해야
            // 한다"
            /// Serves the empty disk whose UUID the query of `handle` names
            /// as the namespace of an NVMe target for one mount over
            /// NVMe-over-WebSocket, its device node opened through the eDMA
            /// open: each binary message carries one command of 64 bytes and
            /// its in-capsule data, which `Namespace` answers with the bytes
            /// of a Read or an Identify and its completion entry of 16 bytes
            /// behind them in one binary message, so the drive takes the
            /// bytes in place; a Read of more than one logical block leaves
            /// its blocks to the splice of the send, from the page cache of
            /// the device to the socket inside the kernel, and a Write of
            /// more than one logical block reaches it as its entry alone, its
            /// data moving from the socket to the device inside the kernel
            /// through `Namespace::receive`. A disk of another UUID
            /// answers `NotFound` and a fault of the open its status; a
            /// message shorter than a command ends the connection, and the
            /// namespace closes at the end of the mount.
            async fn namespace(
                handle: HttpHandle,
                queue: TypedTx<Option<Order>, RawFd>,
            ) -> Result<HttpResponse> {
                let opened = async {
                    let Query { resource, .. } = handle.query()?;
                    let disks = Disk::list().await?;
                    let Some(disk) =
                        disks.iter().find(|disk| disk.uuid() == resource)
                    else {
                        bail!(NotFound, "resource {resource}");
                    };
                    let path = Self::devices().await?.join(disk.name());
                    Namespace::open(&path, disk.bytes(), disk.id()).await
                };
                let mut namespace = match opened.await {
                    Ok(namespace) => namespace,
                    Err(error) => return Http::fault(handle, error).await,
                };
                let fd = handle.as_raw_fd();
                let answer = async |_: &mut Controller,
                                    message: &Rc<Vec<u8>>,
                                    left: u64,
                                    completion: &mut Vec<u8>,
                                    _: &TypedTx<Option<Order>, RawFd>| {
                    let Ok((entry, data)) = Entry::read_from_prefix(message)
                    else {
                        bail!(InvalidData, "a command of {}", message.len());
                    };
                    if let Some((device, offset, count, done)) =
                        namespace.splice(&entry)
                    {
                        completion.extend_from_slice(done.as_bytes());
                        return Ok(Some((device, offset, count)));
                    }
                    let mut rest = Vec::new();
                    let data = match left {
                        0 => data,
                        _ => {
                            let received =
                                namespace.receive(&entry, fd, left).await;
                            if let Some(done) = received {
                                completion.extend_from_slice(done.as_bytes());
                                return Ok(None);
                            }
                            let left = left.to_usize_or_max();
                            Self::payload(fd, &mut rest, left).await?;
                            &rest[..]
                        }
                    };
                    let answered =
                        namespace.answer(&entry, data, completion).await;
                    completion.extend_from_slice(answered.as_bytes());
                    Ok(None)
                };
                let served = Self::serve(handle, queue, answer).await;
                let closed = namespace.close().await;
                closed.and(served)
            }

            // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로
            // 컨트롤러를 무중단 배포하라." and "무중단 배포에는 마운트나 VPN,
            // 원격 접속 등 일체 연결이 끊기지 않게 하는 것을 포함한다."
            /// Connects to the controller that serves at the local address,
            /// when one answers there, ahead of the bind of the local HTTP
            /// owner, so the connection reaches that controller alone, and
            /// hands it to the owner as its first order, which takes the
            /// drives of that controller over it.
            pub async fn precede(&self) -> Result<()> {
                match builtins::socket::connect_tcp(LOCAL).await {
                    Ok(predecessor) => {
                        let order = Order::Take(predecessor);
                        self.queue.tx.send(Some(order)).await
                    }
                    Err(_) => Ok(()),
                }
            }

            /// Takes the drives of the controller before this one over
            /// `predecessor`, the connection of `precede`: asks them at
            /// `/v1/hand`, then reads that connection to its end, which
            /// comes once that controller closed its listening socket and
            /// shut its last connections down, so each link of this owner
            /// reaches this controller alone; then adopts each handed drive.
            /// A fault hands one line to the log owner, and the owner serves
            /// on.
            async fn take(&self, predecessor: OwnedFd) {
                let mut client = HttpClient::from_fd(predecessor);
                let handed = async {
                    let request = client.post(HANDOVER).send().await?;
                    let body = request.response().await?.body().await?;
                    let handed: Vec<Handover> = body.parse_json_bytes().await?;
                    let (fd, mut end) = (client.as_raw_fd(), Vec::<u8>::new());
                    // The read on first progress of wasm-direct-http
                    // (`lib.rs:798`): zero bytes at the end of the
                    // connection, an end that raises zero errors.
                    while builtins::socket::recv(fd, &mut end, PAGE, true)
                        .await
                        .is_ok_and(|read| read > u64::MIN)
                    {
                        end.clear();
                    }
                    Ok::<_, Error>(handed)
                };
                let handed = handed.await;
                let handed = client.close().await.and(handed);
                let handed = match handed {
                    Ok(handed) => handed,
                    Err(error) => {
                        let line = format!(
                            "failed to take the drives of the controller \
                             before this one: {error}"
                        );
                        let _ = self.log.send(line).await;
                        return;
                    }
                };
                for (drive, root, fd, state) in handed {
                    if let Err(error) = self.adopt(drive, root, fd, state).await
                    {
                        let line = format!("failed to adopt a drive: {error}");
                        let _ = self.log.send(line).await;
                    }
                }
            }

            /// Adopts `drive` over the volume at `root` with its state
            /// `state` when `fd` points to a FUSE device found in the
            /// process's mount table: this controller holds it from
            /// its start and opens no /dev/fuse of its own before its first
            /// order ends, so the descriptor is the one of that drive; a
            /// work of the owner of its own serves it through `Fuse::adopt`
            /// with a link of its own. A drive the controller before it
            /// mounted after the start of this one, whose descriptor this
            /// controller lacks, leaves unmounted with its directory
            /// removed. A block drive, whose target names the block device
            /// of a controller of the host, goes to `attach` with that
            /// instance.
            async fn adopt(
                &self,
                drive: Drive,
                root: String,
                fd: RawFd,
                state: Vec<u8>,
            ) -> Result<()> {
                let [head, tail] = NODE;
                let target =
                    drive.target.rsplit('/').next().unwrap_or_default();
                if let Some(instance) = target
                    .strip_prefix(head)
                    .and_then(|name| name.strip_suffix(tail))
                    .filter(|digits| {
                        !digits.is_empty()
                            && digits.bytes().all(|byte| byte.is_ascii_digit())
                    })
                {
                    let queue = self.queue.tx.detach();
                    let instance = Some(String::from(instance));
                    let attached = Self::attach(
                        drive.resource,
                        queue,
                        instance,
                        drive.peer,
                    );
                    return attached.await.map(drop);
                }
                if !Fuse::is_inherited_device(fd).await? {
                    let point = PathBuf::try_from(drive.target.as_str())?;
                    let unmounted = Fuse::unmount(&drive.target);
                    return unmounted.and(builtins::fs::rmdir(&point).await);
                }
                // SAFETY: `fd` names the /dev/fuse descriptor of the drive,
                // open from the start of this controller.
                let device = unsafe { OwnedFd::from_raw_fd(fd) }?;
                let address = Self::address(drive.peer.as_deref())?;
                let queue = self.queue.tx.detach();
                runtime::spawn_local(async move {
                    let adopted = async {
                        let link = Link::open(address).await?;
                        let fuse = Fuse::adopt(device, &state, link).await?;
                        let Pipe2 { rx, tx } = pipe::pipe2(STOP).await?;
                        let id = rx.as_raw_fd();
                        let target = drive.target.clone();
                        let open = Order::Open(id, tx, Some((drive, root)));
                        queue.send(Some(open)).await?;
                        queue.send(Some(Order::Drive(fuse, target, rx))).await
                    };
                    if let Err(error) = adopted.await {
                        let line = format!("failed to adopt a drive: {error}");
                        let _ = queue.send(Some(Order::Fault(line))).await;
                    }
                });
                Ok(())
            }

            // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
            // 끊기지 않게 하는 것을 포함한다."
            /// Clears the flags of `fd`, the /dev/fuse descriptor of a drive,
            /// through fcntl(2) of the os item, so the release that follows
            /// inherits it at its start; a failure answers its error, and the
            /// drive serves on.
            #[cfg(feature = "update")]
            fn inherit(fd: RawFd) -> Result<()> {
                // SAFETY: `fd` names a descriptor its drive holds open.
                if unsafe { crate::os::linux::fcntl(fd, consts::F_SETFD, 0) }
                    != 0
                {
                    return Err(Error::last_os_error());
                }
                Ok(())
            }

            /// Runs `fuse`, the drive at `target`, beside the read of `rx`,
            /// the receiving end of its stop pipe, on a worker of the owner
            /// of its own; a fault of its end goes to the owner as one line.
            fn spawn(
                &self,
                fuse: Fuse,
                target: String,
                rx: TypedRx<Result<()>>,
            ) {
                let queue = self.queue.tx.detach();
                runtime::spawn_local(async move {
                    let driven = Self::pool(fuse, target, rx, queue).await;
                    if let Err(error) = driven {
                        let line = format!("failed to end a drive: {error}");
                        let _ = queue.send(Some(Order::Fault(line))).await;
                    }
                });
            }

            // 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의
            // 벤치마킹 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게
            // 최대한 낼 수 있어야 하며, 여기서 성능이란 대역폭과 지연시간을
            // 의미한다."
            /// Runs `fuse`, the drive at `point`, through `drive` on one
            /// local thread of `PoolBuilder` of wasm-direct-core on the
            /// default runtime builder, so its loop on /dev/fuse and its link
            /// take a thread apart from the one that answers the link, and
            /// waits on the reply pipe of the outcome of its serve; then the
            /// worker joins. A fault ahead of the worker runs `drive` on this
            /// thread and answers that fault at its end.
            async fn pool(
                fuse: Fuse,
                point: String,
                rx: TypedRx<Result<()>>,
                queue: TypedTx<Option<Order>, RawFd>,
            ) -> Result<()> {
                let built = async {
                    let ends = pipe::pipe2(REPLIES).await?;
                    let rt = RuntimeBuilder::try_default()?;
                    let pool = PoolBuilder {
                        cpu_affinity: false,
                        max_local_threads: THREADS,
                        rt,
                    };
                    Ok::<_, Error>((pool.build(Self::own).await?, ends))
                };
                let (
                    pool,
                    Pipe2 {
                        rx: ended,
                        tx: ends,
                    },
                ) = match built.await {
                    Ok(built) => built,
                    Err(error) => {
                        let driven = Self::drive(fuse, point, rx, queue).await;
                        return driven.and(Err(error));
                    }
                };
                let owned = Owned {
                    fuse,
                    point,
                    rx,
                    queue,
                    ends,
                };
                let sent = pool.send(owned).await;
                let served = ended.next().await;
                drop(pool);
                let closed = ended.close().await;
                sent.and(closed)?;
                served?
            }

            /// The work of the drive owner of a drive on its worker: serves
            /// the drive it takes through `drive` and hands the outcome of
            /// its serve back.
            async fn own(args: ThreadArgs<Owned>) -> Result<()> {
                let Owned {
                    fuse,
                    point,
                    rx,
                    queue,
                    ends,
                } = args.signal.next().await?;
                let served = Self::drive(fuse, point, rx, queue).await;
                let ended = ends.send(served).await;
                ended.and(ends.close().await)
            }

            // 교시: "모든 wasm-direct-fs 는 콘솔에서든 탐색기에서든
            // 명령어로든 언마운트가능한 상태로 하라." and "제거 과정엔 종료
            // 과정이 당연히 포함된다." and "무중단 배포에는 마운트나 VPN,
            // 원격 접속 등 일체 연결이 끊기지 않게 하는 것을 포함한다."
            /// Runs `fuse`, the drive at `point`, beside one read of `rx`,
            /// its stop pipe, whose sending end the owner on `queue` holds
            /// from before the mount: the close of that end, the stop,
            /// unmounts the drive, so its read of /dev/fuse ends, and an
            /// unmount of the user ends it the same way, and then its
            /// directory leaves; a message on the pipe, the hand, hands the
            /// drive through `Fuse::hand`, its directory stays and its
            /// device stays open for the release that follows, the end of
            /// this process closing it. Its end reaches the owner, and the
            /// read of the stop pipe runs to its end before the receiver
            /// closes.
            async fn drive(
                fuse: Fuse,
                point: String,
                rx: TypedRx<Result<()>>,
                queue: TypedTx<Option<Order>, RawFd>,
            ) -> Result<()> {
                let target = PathBuf::try_from(point.as_str())?;
                let id = rx.as_raw_fd();
                let (served, shut) = {
                    let mut stopped = pin!(rx.next().fuse());
                    let mut unmounted = None;
                    let hand = async {
                        if stopped.as_mut().await.is_err() {
                            unmounted = Some(Fuse::unmount(&point));
                        }
                    };
                    let handed = fuse.hand(hand).await;
                    let (served, order) = match (handed, unmounted) {
                        (Ok(Some((device, state))), None) => {
                            let device = device.into_raw_fd();
                            (Ok(()), Order::Handed(id, device, state))
                        }
                        (handed, unmounted) => {
                            let closed = match handed {
                                Ok(Some((device, _))) => device.close().await,
                                handed => handed.map(drop),
                            };
                            let unmounted = unmounted.unwrap_or(Ok(()));
                            let removed = builtins::fs::rmdir(&target).await;
                            let served = closed.and(unmounted).and(removed);
                            let fault = served.as_ref().err().map(|error| *error.kind());
                            (served, Order::Shut(id, fault))
                        }
                    };
                    let shut = queue.send(Some(order)).await;
                    if !stopped.is_terminated() {
                        let _ = stopped.await; // the stop itself: a closed end
                    }
                    (served, shut)
                };
                let closed = rx.close().await;
                shut.and(closed).and(served)
            }

            /// The directory of the drive of `resource` and its owner, the
            /// real user and group of the process. Prefer the runtime
            /// directory supplied by the service manager or the account.
            async fn target(resource: &str) -> Result<(String, [u32; 2])> {
                let options = FileOptions::default().read_only();
                let procfs = Mounts::read().await?.procfs()?;
                let file = File::open(&procfs.join(STATUS), options).await?;
                let mut status = Vec::new();
                let fd = file.as_raw_fd();
                let read = pipe::pread(fd, 0, &mut status, PAGE, false).await;
                file.close().await?;
                read?;
                let status = String::from_utf8(status)?;
                let real = |head: &str| {
                    let ids =
                        status.lines().find_map(|line| line.strip_prefix(head));
                    ids?.split_whitespace().next()?.parse().ok()
                };
                let (Some(user), Some(group)) = (real(UID), real(GID)) else {
                    bail!(InvalidData, "a status without its user");
                };
                let directory =
                    Self::mount_directory(&procfs).await?.ok_or_else(|| {
                        Error::NotFound(format_args!(
                            "the service and account supply no mount directory"
                        ))
                    })?;
                let target = format!("{directory}/{resource}");
                Ok((target, [user, group]))
            }

            async fn mount_directory(
                procfs: &PathBuf,
            ) -> Result<Option<String>> {
                let path = procfs.join("self/environ");
                let options = FileOptions::default().read_only();
                let file = match File::open(&path, options).await {
                    Ok(file) => file,
                    Err(error)
                        if matches!(
                            error.kind(),
                            ErrorKind::NotFound | ErrorKind::PermissionDenied
                        ) =>
                    {
                        return Ok(None);
                    }
                    Err(error) => return Err(error),
                };
                let mut bytes = Vec::new();
                let read = async {
                    loop {
                        let offset = i64::try_from(bytes.len())
                            .map_err(|_| ErrorKind::InvalidData)?;
                        if pipe::pread(
                            file.as_raw_fd(),
                            offset,
                            &mut bytes,
                            PAGE,
                            false,
                        )
                        .await?
                            == 0
                        {
                            return Ok::<_, Error>(());
                        }
                    }
                }
                .await;
                let closed = file.close().await;
                read.and(closed)?;
                Ok(Self::directory_from_environment(&bytes))
            }

            fn directory_from_environment(bytes: &[u8]) -> Option<String> {
                let value = |name: &str| {
                    bytes.split(|byte| *byte == 0).find_map(|entry| {
                        let (key, value) = core::str::from_utf8(entry)
                            .ok()?
                            .split_once('=')?;
                        (key == name).then_some(value)
                    })
                };
                let absolute = |path: &&str| {
                    path.trim_end_matches(SLASH)
                        .strip_prefix(SLASH)
                        .is_some_and(|rest| {
                            rest.split(SLASH).all(|part| {
                                !part.is_empty()
                                    && !matches!(part, CURRENT | PARENT)
                            })
                        })
                };
                value("RUNTIME_DIRECTORY")
                    .and_then(|paths| paths.split(':').find(absolute))
                    .or_else(|| value("XDG_RUNTIME_DIR").filter(absolute))
                    .or_else(|| {
                        value("STATE_DIRECTORY")
                            .and_then(|paths| paths.split(':').find(absolute))
                    })
                    .or_else(|| value("XDG_STATE_HOME").filter(absolute))
                    .map(|path| String::from(path.trim_end_matches(SLASH)))
                    .or_else(|| {
                        let home = value("HOME").filter(absolute)?;
                        Some(format!(
                            "{}/.local/state",
                            home.trim_end_matches(SLASH)
                        ))
                    })
            }

            async fn devices() -> Result<PathBuf> {
                Mounts::read().await?.devfs().await?.ok_or_else(|| {
                    Error::NotFound(format_args!(
                        "no device filesystem in the mount table"
                    ))
                })
            }

            // 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의
            // 벤치마킹 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게
            // 최대한 낼 수 있어야 하며, 여기서 성능이란 대역폭과 지연시간을
            // 의미한다."
            /// Serves one mount for the request `handle` through `serve`,
            /// each read of at least `LARGE` bytes answered by the read owner
            /// of the mount, one local thread of `PoolBuilder` of
            /// wasm-direct-core with a `Controller` of its own, so the copy
            /// of a large read leaves the thread that sends the answers; a
            /// remove or a rename closes the held file of the read owner
            /// first, so a path it holds names the file the path names. At
            /// the end of the mount the sending end of the asks closes, the
            /// read owner closes its file and answers its outcome, and the
            /// worker joins. A fault ahead of the worker serves the mount on
            /// this thread alone.
            async fn link(
                handle: HttpHandle,
                queue: TypedTx<Option<Order>, RawFd>,
            ) -> Result<HttpResponse> {
                let runtime = match Mounts::read()
                    .await
                    .and_then(|mounts| mounts.procfs())
                {
                    Ok(procfs) => {
                        Self::mount_directory(&procfs).await.ok().flatten()
                    }
                    Err(_) => None,
                };
                let runtime = runtime.and_then(|directory| {
                    directory.split(SLASH).nth(1).map(String::from)
                });
                let built = async {
                    let asks = pipe::pipe2(ASKS).await?;
                    let answers = pipe::pipe2(ASKS).await?;
                    let ends = pipe::pipe2(REPLIES).await?;
                    let rt = RuntimeBuilder::try_default()?;
                    let pool = PoolBuilder {
                        cpu_affinity: false,
                        max_local_threads: THREADS,
                        rt,
                    };
                    let pool = pool.build(Self::far).await?;
                    Ok::<_, Error>((pool, asks, answers, ends))
                };
                let (pool, asks, answers, ends) = match built.await {
                    Ok(built) => built,
                    Err(error) => {
                        let answer = async |controller: &mut Controller,
                                            message: &Rc<Vec<u8>>,
                                            left: u64,
                                            completion: &mut Vec<u8>,
                                            queue: &TypedTx<
                            Option<Order>,
                            RawFd,
                        >| {
                            Self::answer(
                                controller,
                                message,
                                left,
                                completion,
                                queue,
                                runtime.as_deref(),
                            )
                            .await
                        };
                        let served = Self::serve(handle, queue, answer).await;
                        return served.and(Err(error));
                    }
                };
                let far = Far {
                    asks: asks.rx,
                    answers: answers.tx,
                    queue: queue.detach(),
                    ends: ends.tx,
                    runtime: runtime.clone(),
                };
                let sent = pool.send(far).await;
                let (asks, answers, ended) = (asks.tx, answers.rx, ends.rx);
                let answer = async |controller: &mut Controller,
                                    message: &Rc<Vec<u8>>,
                                    left: u64,
                                    completion: &mut Vec<u8>,
                                    queue: &TypedTx<Option<Order>, RawFd>| {
                    let command = FileCommand::decode(message)?;
                    let opcode = command.opcode();
                    // A write leaves the writes ahead to `Controller`, which
                    // runs a write apart from them beside them.
                    if opcode != FileCommand::WRITE {
                        controller.land().await;
                    }
                    if opcode == FileCommand::READ && command.length() >= LARGE
                    {
                        let taken = mem::take(completion);
                        asks.send(Some((message.to_vec(), taken))).await?;
                        let (taken, answered) = answers.next().await?;
                        *completion = taken;
                        return answered;
                    }
                    if opcode == FileCommand::REMOVE
                        || opcode == FileCommand::RENAME
                    {
                        asks.send(None).await?;
                        answers.next().await?.1?;
                    }
                    Self::answer(controller, message, left, completion, queue, runtime.as_deref())
                        .await
                };
                let served = Self::serve(handle, queue, answer).await;
                let closed = asks.close().await;
                let outcome = ended.next().await;
                drop(pool);
                let shut = answers.close().await.and(ended.close().await);
                let outcome = outcome.and_then(|outcome| outcome);
                sent.and(closed).and(shut).and(outcome)?;
                served
            }

            /// The work of the read owner of a mount on its worker: answers
            /// each ask through `answer` with a `Controller` of its own until
            /// the sending end of the asks closes, a `None` closing its held
            /// file, then closes that file, hands the outcome back and closes
            /// its ends.
            async fn far(args: ThreadArgs<Far>) -> Result<()> {
                let Far {
                    asks,
                    answers,
                    queue,
                    ends,
                    runtime,
                } = args.signal.next().await?;
                let mut controller = Controller::default();
                let served = async {
                    while let Ok(ask) = asks.next().await {
                        let answer = match ask {
                            Some((message, mut completion)) => {
                                let answered = Self::answer(
                                    &mut controller,
                                    &Rc::new(message),
                                    0,
                                    &mut completion,
                                    &queue,
                                    runtime.as_deref(),
                                )
                                .await;
                                (completion, answered)
                            }
                            None => {
                                let held = mem::take(&mut controller);
                                (
                                    Vec::new(),
                                    held.close().await.map(|()| Lead(None)),
                                )
                            }
                        };
                        answers.send(answer).await?;
                    }
                    Ok::<_, Error>(())
                };
                let served = served.await;
                let closed = controller.close().await;
                let ended = ends.send(served.and(closed)).await;
                let shut = asks.close().await.and(answers.close().await);
                ended.and(shut).and(ends.close().await)
            }

            // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각
            // 반응하고" and "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
            // wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이
            // 해당 작업담당자 task 를 전용으로 만들어 작업을 비동기
            // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
            // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각
            // 반응하고"
            /// Answers the command of `message` into `completion` through
            /// `Controller`, each path through a runtime directory placed
            /// beside the live drives the owner on `queue` answers for it, so
            /// no work of a drive waits on a drive its own runtime serves,
            /// a listing of the directory that holds its own target among
            /// them, and every link of the path reaches the link-free walk
            /// of `Controller` as a name; a read of `SPLICE` bytes or more
            /// with bytes past its offset answers through
            /// `Controller::splice`, its bytes left to the splice of the send.
            async fn answer(
                controller: &mut Controller,
                message: &Rc<Vec<u8>>,
                _: u64,
                completion: &mut Vec<u8>,
                queue: &TypedTx<Option<Order>, RawFd>,
                runtime: Option<&str>,
            ) -> Result<Lead> {
                let reach = async |path: PathBuf| {
                    // Handover can still carry a drive created by an
                    // earlier controller under the system runtime tree.
                    let run = RUN.trim_start_matches(SLASH);
                    if !path
                        .split(SLASH)
                        .any(|name| name == run || runtime == Some(name))
                    {
                        return Ok(path);
                    }
                    let drives = Self::list(queue).await?;
                    Self::place(path, &drives)
                };
                if FileCommand::decode(message)?.length() < SPLICE {
                    let answered =
                        controller.answer_shared(message, completion, &reach);
                    return answered.await.map(|()| Lead(None));
                }
                let spliced =
                    controller.splice_shared(message, completion, &reach);
                spliced.await.map(Lead)
            }

            // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각
            // 반응하고"
            /// The path that reaches `path` with zero crossings of a live
            /// drive of `drives` while every name of it stays a name: each
            /// directory that stands as the target of a drive goes on at the
            /// root of its volume, and a link goes on as its own name, so the
            /// link-free walk of `Controller` answers `ELOOP` at a link a
            /// user swaps in for a directory of the path, crossed or not.
            /// A relative path, a path that meets no drive, and every path
            /// while no drive lives, answers as it stands.
            fn place(
                path: PathBuf,
                drives: &[(Drive, String)],
            ) -> Result<PathBuf> {
                if drives.is_empty() || !path.starts_with(SLASH) {
                    return Ok(path);
                }
                let mut placed = String::new();
                let mut crossed = false;
                for name in path.split(SLASH) {
                    if name.is_empty() || name == CURRENT {
                        continue;
                    }
                    if name == PARENT {
                        placed.truncate(placed.rfind(SLASH).unwrap_or(0));
                        continue;
                    }
                    placed.push(SLASH);
                    placed.push_str(name);
                    let drive =
                        drives.iter().find(|(drive, _)| drive.target == placed);
                    if let Some((_, root)) = drive {
                        placed.clear();
                        placed.push_str(root.trim_end_matches(SLASH));
                        crossed = true;
                    }
                }
                if !crossed {
                    return Ok(path);
                }
                if placed.is_empty() {
                    placed.push(SLASH);
                }
                PathBuf::try_from(placed)
            }

            /// The reach of a path for the file works of the controller: it
            /// asks the owner for the live drives through a detached sending
            /// end of its pipe and answers the path `walk` gives beside them.
            pub fn reach(
                &self,
            ) -> impl AsyncFn(PathBuf) -> Result<PathBuf> + Copy + use<>
            {
                let queue = self.queue.tx.detach();
                async move |path| {
                    Self::walk(path, &Self::list(&queue).await?).await
                }
            }

            /// The path that reaches `path` with zero crossings of a live
            /// drive of `drives`: from the root, each name that reads as a
            /// link through the eDMA `read_link` of wasm-direct-core goes on
            /// at the target of the link, and each directory that stands as
            /// the target of a drive goes on at the root of its volume, so no
            /// eDMA work of the controller waits on a drive its own runtime
            /// serves. A walk that meets no drive answers `path` as it
            /// stands, so its faults and the magic links of procfs stay with
            /// the kernel, whose own walk meets no drive either; past a
            /// drive, a name the machine lacks answers the fault of its
            /// `read_link` and more than `LINKS` links answer
            /// `InvalidInput`. A relative path, and every path while no
            /// drive lives, answers as it stands.
            async fn walk(
                path: PathBuf,
                drives: &[(Drive, String)],
            ) -> Result<PathBuf> {
                if drives.is_empty() || !path.starts_with(SLASH) {
                    return Ok(path);
                }
                use alloc::borrow::Cow;

                let mut names = path.split(SLASH);
                let mut pending = Vec::new();
                let mut walked = String::new();
                let mut links = 0;
                let mut crossed = false;
                while let Some(name) = pending
                    .pop()
                    .map(Cow::Owned)
                    .or_else(|| names.next().map(Cow::Borrowed))
                {
                    if name.is_empty() || name == CURRENT {
                        continue;
                    }
                    if name == PARENT {
                        walked.truncate(walked.rfind(SLASH).unwrap_or(0));
                        continue;
                    }
                    let parent = walked.len();
                    walked.push(SLASH);
                    walked.push_str(&name);
                    let drive = drives
                        .iter()
                        .find(|(drive, _)| drive.target == walked);
                    if let Some((drive, root)) = drive {
                        if let Some(peer) = &drive.peer {
                            bail!(
                                Unsupported,
                                "path {path:?}: drive of {peer}"
                            );
                        }
                        walked.clear();
                        walked.push_str(root.trim_end_matches(SLASH));
                        crossed = true;
                        continue;
                    }
                    let link = PathBuf::try_from(walked.as_str())?;
                    match builtins::fs::read_link(&link).await {
                        Ok(link) if links < LINKS => {
                            links += 1;
                            if link.starts_with(SLASH) {
                                walked.clear();
                            } else {
                                walked.truncate(parent);
                            }
                            pending.extend(link.rsplit(SLASH).map(String::from));
                        }
                        Err(error)
                            if *error.kind() == ErrorKind::InvalidInput =>
                        {}
                        _ if !crossed => return Ok(path),
                        Ok(_) => {
                            bail!(InvalidInput, "path {path:?}: {LINKS} links")
                        }
                        Err(error) => return Err(error),
                    }
                }
                if !crossed {
                    return Ok(path);
                }
                if walked.is_empty() {
                    walked.push(SLASH);
                }
                PathBuf::try_from(walked)
            }
        }
    }
    windows => {
        use core::net::SocketAddr;

        use serde::Deserialize;
        use wasm_direct_capacity::volume::Volume;
        use wasm_direct_console::mount_state::MountState;
        use wasm_direct_core::{
            RuntimeBuilder, builtins,
            default::TryDefault,
            error::{Error, bail},
            pipe::TypedRx,
            runtime,
            serde::BytesDeserialize,
            thread::pool::{PoolBuilder, ThreadArgs, ThreadPool},
        };
        use wasm_direct_fs_driver::{link::Link, winfsp::WinFsp};
        use wasm_direct_http::HttpClient;

        use crate::os::windows::{
            GetCurrentPackageFullName, GetModuleFileNameW, RegDeleteTreeW,
            RegSetKeyValueW, SHChangeNotify, assigned_drive_letters,
        };

        use self::consts::{
            BACKSLASH, COLON, LOCAL, REPLIES, SEPARATORS, THREADS,
        };

        const EJECT_DRIVE: &str = "eject-drive";
        const EJECT_ROUTE: &str = "/v1/eject-drive";
        const EJECT_HEADER: &str = "x-datapond-eject";
        const HKCU: isize = i32::MIN as isize + 1;

        /// Keeps the Explorer command registered for the life of the drive.
        struct EjectVerb(Vec<u16>);

        impl EjectVerb {
            fn changed() {
                const SHCNE_ASSOCCHANGED: i32 = 0x0800_0000;
                // SAFETY: this notification takes no item pointers.
                unsafe {
                    SHChangeNotify(
                        SHCNE_ASSOCCHANGED,
                        0,
                        core::ptr::null(),
                        core::ptr::null(),
                    )
                };
            }
        }

        impl Drop for EjectVerb {
            fn drop(&mut self) {
                // SAFETY: the subkey name is backed by a NUL-terminated buffer.
                unsafe { RegDeleteTreeW(HKCU, self.0.as_ptr()) };
                Self::changed();
            }
        }

        #[derive(Deserialize)]
        struct EjectDrive {
            target: String,
        }

        impl Mount {
            pub(crate) fn take_eject(switches: &ArgMatches) -> Option<&str> {
                switches.get_one::<String>(EJECT_DRIVE).map(String::as_str)
            }

            fn drive_letter(target: &str) -> Result<u8> {
                let [letter, b':'] = target.trim_end_matches(SEPARATORS).as_bytes() else {
                    bail!(InvalidInput, "drive letter of {target:?}");
                };
                let letter = letter.to_ascii_uppercase();
                if !letter.is_ascii_uppercase() {
                    bail!(InvalidInput, "drive letter of {target:?}");
                }
                Ok(letter)
            }

            /// Unmounts the selected drive through the active local controller
            /// without opening a second controller or touching its settings.
            pub(crate) async fn eject(target: &str) -> Result<()> {
                let letter = char::from(Self::drive_letter(target)?);
                let path = format!("{EJECT_ROUTE}?target={letter}%3A");
                let mut client = HttpClient::connect(LOCAL).await?;
                let result = async {
                    let mut request = client.post(&path);
                    request.header(EJECT_HEADER, "1")?;
                    let response = request.send().await?.response().await?;
                    if response.status() != 200 {
                        bail!(InvalidData, "eject {target:?}: HTTP {}", response.status());
                    }
                    Ok(())
                }.await;
                client.close().await.and(result)
            }

            async fn eject_drive(
                handle: HttpHandle,
                queue: TypedTx<Option<Order>, RawFd>,
            ) -> Result<HttpResponse> {
                let released = async {
                    if *handle.method() != HttpMethod::POST {
                        bail!(InvalidInput, "eject requires POST");
                    }
                    if handle.get_header_first(EJECT_HEADER) != Some("1")
                        || handle.get_header_first("origin").is_some()
                    {
                        bail!(PermissionDenied, "eject requires the local command");
                    }
                    let EjectDrive { target } = handle.query()?;
                    let selector = ReleaseDrive::Letter(Self::drive_letter(&target)?);
                    if !Self::release(&queue, selector).await? {
                        bail!(NotFound, "mounted drive {target:?}");
                    }
                    Ok(())
                }.await;
                if let Err(error) = released {
                    return Http::fault(handle, error).await;
                }
                Http::ok(handle).await?.send().await
            }

            fn register_eject_verb(target: &str) -> Result<EjectVerb> {
                const REG_SZ: u32 = 1;
                const REG_EXPAND_SZ: u32 = 2;
                const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
                const VERB: &str = r"Software\Classes\Drive\shell\DataPond.Eject";
                let letter = char::from(Self::drive_letter(target)?);
                let key = format!("{VERB}.{letter}");
                let mut package_length = 0;
                // SAFETY: a null name queries the required length only.
                let packaged = unsafe {
                    GetCurrentPackageFullName(&mut package_length, core::ptr::null_mut())
                } == ERROR_INSUFFICIENT_BUFFER;
                let (executable, kind) = if packaged {
                    // Explorer launches the MSIX execution alias outside the
                    // package. It stays usable across versioned package paths.
                    let alias = r"%LOCALAPPDATA%\Microsoft\WindowsApps\wasm-direct-controller.exe";
                    (String::from(alias), REG_EXPAND_SZ)
                } else {
                    let mut name = alloc::vec![0_u16; 32_768];
                    let capacity = u32::try_from(name.len()).unwrap_or_default();
                    // SAFETY: the buffer has capacity for the UTF-16 path.
                    let length = unsafe {
                        GetModuleFileNameW(core::ptr::null_mut(), name.as_mut_ptr(), capacity)
                    };
                    if length == 0 || length >= capacity {
                        bail!(InvalidFilename, "the Explorer eject command");
                    }
                    let name = String::from_utf16(&name[..length as usize])
                        .map_err(|_| ErrorKind::InvalidFilename)?;
                    (name, REG_SZ)
                };
                let command = format!("\"{executable}\" --{EJECT_DRIVE} %1");
                let wide = |value: &str| value.encode_utf16().chain([0]).collect::<Vec<_>>();
                let verb = EjectVerb(wide(&key));
                let command_key = wide(&format!("{key}\\command"));
                let write = |key: &[u16], name: &str, value: &str, kind: u32| -> Result<()> {
                    let name = wide(name);
                    let value = wide(value);
                    let bytes = u32::try_from(core::mem::size_of_val(value.as_slice()))
                        .map_err(|_| ErrorKind::InvalidInput)?;
                    // SAFETY: each argument points to a NUL-terminated UTF-16
                    // string and bytes includes the value's terminator.
                    let status = unsafe {
                        RegSetKeyValueW(HKCU, key.as_ptr(), name.as_ptr(), kind, value.as_ptr().cast(), bytes)
                    };
                    if status != 0 {
                        bail!(PermissionDenied, "Explorer eject verb, status {status}");
                    }
                    Ok(())
                };
                // Explorer exposes the filesystem property to callers but
                // does not evaluate it for a Drive verb's AppliesTo filter.
                let filter = format!("System.ItemPathDisplay:=\"{letter}:\\\"");
                write(&verb.0, "AppliesTo", &filter, REG_SZ)?;
                write(&command_key, "", &command, kind)?;
                write(&verb.0, "MUIVerb", "꺼내기", REG_SZ)?;
                EjectVerb::changed();
                Ok(verb)
            }
        }

        /// The query of a drive: the UUID of the resource it mounts, and for
        /// a resource of another machine the key of that machine in the
        /// network of the account and the mount point of the volume there.
        #[derive(Deserialize)]
        struct Query {
            peer: Option<String>,
            resource: String,
            root: Option<String>,
        }

        /// The ask of a `WinFsp` drive to the mount owner: the mounts its
        /// link reaches, the serial of its volume, the root of its volume,
        /// and the sending end of the pipe that answers the asker once the
        /// drive stands.
        struct Asked {
            address: SocketAddr,
            serial: u32,
            root: String,
            mounted: TypedTx<Result<()>, RawFd>,
        }

        /// What the volume owner of a drive takes on its worker: the mounts
        /// its link reaches, the serial and the drive letter of its volume,
        /// the root it serves, and the reply pipes of the descriptor of its
        /// volume and of the outcome of its serve.
        struct Owned {
            address: SocketAddr,
            serial: u32,
            letter: String,
            root: String,
            volumes: TypedTx<Result<RawFd>>,
            ends: TypedTx<Result<()>>,
        }

        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
        // 않게 하는 것을 포함한다."
        /// The drives the stop of a handover carries beside the pairs of the
        /// VPN owner, none from a controller of an earlier release.
        #[derive(Deserialize)]
        struct Carried {
            #[serde(default)]
            drives: Vec<Handover>,
        }

        /// The hand of the drives for the stop of a handover, through a
        /// detached sending end of the queue of the owner.
        pub struct Handing(TypedTx<Option<Order>, RawFd>);

        impl Handing {
            /// A detached copy of this handing, one for each request of the
            /// stop.
            pub fn detach(&self) -> Self {
                Self(self.0.detach())
            }

            /// Hands the owner `Hand` and answers in JSON the console
            /// `Mount` and the root of the volume of each live drive once
            /// every one of them ended, so its letter stands free for the
            /// release that follows.
            pub async fn hand(&self) -> Result<Vec<u8>> {
                let handed = Mount::ask(&self.0, Order::Hand).await?;
                handed.to_json_bytes().await
            }
        }

        impl Mount {
            // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
            // 끊기지 않게 하는 것을 포함한다."
            /// The hand of the drives of the owner for the stop of a
            /// handover.
            pub fn handing(&self) -> Handing {
                Handing(self.queue.tx.detach())
            }

            /// Mounts again each drive that the stop answer `handover` of the
            /// controller before this one carries, at its letter, through
            /// the queue of the owner, which `run` serves meanwhile; a drive
            /// that fails hands one line to the log owner.
            pub fn resume(
                &self,
                handover: Vec<u8>,
            ) -> impl Future<Output = Result<()>> + use<> {
                let queue = self.queue.tx.detach();
                let log = self.log.detach();
                async move {
                    let carried: Carried = handover.parse_json_bytes().await?;
                    for (drive, root) in carried.drives {
                        let again = Self::again(
                            &queue,
                            drive.peer,
                            drive.resource,
                            Some(root),
                            Some(drive.target),
                        );
                        if let Err(error) = again.await {
                            let line =
                                format!("failed to mount again: {error}");
                            let _ = log.send(line).await;
                        }
                    }
                    Ok(())
                }
            }

            // 교시: "Windows 에서는 D: 와 같이 드라이브로" and "이 UUID 는
            // 마운트 시의 디렉토리명 등 충돌이 발생하지 않아야 하는 모든 곳에
            // 사용하되, 별칭이나 human-readable UI/UX 등 표현법과는
            // 구분하라." and "마운트 시 드라이브 심볼 "D:" 등은 내 입장에서
            // 편리하게 사용할 수 있는 형태를 의미한다."
            /// Mounts the volume of the machine whose UUID the query of
            /// `handle` names as a drive letter of the logon session of the
            /// controller, through a `WinFsp` drive linked to
            /// `GET /v1/mount` of this controller, whose work the owner on
            /// `queue` runs, and answers once the drive stands; a query that
            /// names a peer and the mount point of a volume of its machine
            /// links the drive to `GET /v1/mount` of that machine in the
            /// network of the account instead, the serial of its volume the
            /// first eight hexadecimal digits of the UUID, and a peer without
            /// a mount point answers `NotFound`; a resource that stands
            /// mounted answers its live drive, and a volume of another UUID
            /// answers `NotFound`.
            async fn start(
                handle: &HttpHandle,
                queue: &TypedTx<Option<Order>, RawFd>,
            ) -> Result<Drive> {
                let Query {
                    peer,
                    resource,
                    root,
                } = handle.query()?;
                Self::again(queue, peer, resource, root, None).await
            }

            // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
            // 끊기지 않게 하는 것을 포함한다."
            /// The work of `start` for the resource `resource` of the peer
            /// `peer` at the mount point `root`, at the drive letter
            /// `letter` when given and the first free one otherwise, so a
            /// drive the controller before this one handed over takes its
            /// letter again.
            async fn again(
                queue: &TypedTx<Option<Order>, RawFd>,
                peer: Option<String>,
                resource: String,
                root: Option<String>,
                letter: Option<String>,
            ) -> Result<Drive> {
                let drives = Self::list(queue).await?;
                if let Some((drive, _)) =
                    drives.iter().find(|(drive, _)| drive.resource == resource)
                {
                    return Ok(drive.clone());
                }
                let (point, serial) = match (&peer, root) {
                    (Some(_), Some(root)) => {
                        let head = resource.get(..8).unwrap_or_default();
                        (
                            root,
                            u32::from_str_radix(head, 16).unwrap_or_default(),
                        )
                    }
                    (Some(_), None) => bail!(NotFound, "root of {resource}"),
                    (None, _) => {
                        let volumes = Volume::list().await?;
                        let Some(volume) = volumes
                            .iter()
                            .find(|volume| volume.uuid() == resource)
                        else {
                            bail!(NotFound, "resource {resource}");
                        };
                        let bytes = volume.id().to_le_bytes();
                        let serial = bytes.first_chunk().copied();
                        let serial =
                            u32::from_le_bytes(serial.unwrap_or_default());
                        (String::from(volume.mount_point()), serial)
                    }
                };
                let root = String::from(point.trim_end_matches(SEPARATORS));
                let address = Self::address(peer.as_deref())?;
                let target = match letter {
                    Some(letter) => letter,
                    None => Self::letter(&drives).await?,
                };
                let drive = Drive {
                    id: resource.clone(),
                    path: String::new(),
                    peer,
                    resource,
                    state: MountState::MOUNTED,
                    target,
                };
                let mounted = pipe::pipe2(ANSWER).await?;
                let Pipe2 { rx, tx } = pipe::pipe2(STOP).await?;
                let id = rx.as_raw_fd();
                let open =
                    Order::Open(id, tx, Some((drive.clone(), root.clone())));
                let asked = Asked {
                    address,
                    serial,
                    root,
                    mounted: mounted.tx.detach(),
                };
                let order = Order::Drive(asked, drive.target.clone(), rx);
                let told = async {
                    queue.send(Some(open)).await?;
                    queue.send(Some(order)).await?;
                    mounted.rx.next().await?
                };
                let told = told.await;
                let closed = mounted.rx.close().await;
                closed.and(mounted.tx.close().await).and(told)?;
                Ok(drive)
            }

            // 교시: "로컬이든 원격이든 리소스에 대한 모든 접근은 로컬
            // 컨트롤러를 통해야 한다."
            /// The mounts a drive links to: `LOCAL` of this controller, or the
            /// HTTP owner of the machine of `peer` in the network of the
            /// account, whose key outside that network answers `NotFound`.
            fn address(peer: Option<&str>) -> Result<SocketAddr> {
                let Some(key) = peer else {
                    return Ok(LOCAL);
                };
                cfg_select! {
                    feature = "vpn" => match crate::vpn::Vpn::peer(key) {
                        (served, shut)
                        Some(address) => Ok(address),
                        None => bail!(NotFound, "peer {key}"),
                    },
                    _ => bail!(NotFound, "peer {key}"),
                }
            }

            /// Runs the drive `asked` at the letter `letter` beside the read
            /// of `rx`, the receiving end of its stop pipe, in a work of the
            /// owner of its own; a fault of its end goes to the owner as one
            /// line.
            fn spawn(
                &self,
                asked: Asked,
                letter: String,
                rx: TypedRx<Result<()>>,
            ) {
                let queue = self.queue.tx.detach();
                runtime::spawn_local(async move {
                    let driven = Self::drive(asked, letter, rx, queue).await;
                    if let Err(error) = driven {
                        let line = format!("failed to end a drive: {error}");
                        let _ = queue.send(Some(Order::Fault(line))).await;
                    }
                });
            }

            // 교시: "제거 과정엔 종료 과정이 당연히 포함된다." and "니놈
            // 새끼는 영구히 작업을 멈추거나 블로킹 이지랄 할 권한이 없다."
            /// Opens the volume of the drive `letter` of `asked` on a worker
            /// of `PoolBuilder` of wasm-direct-core, since the driver holds
            /// the thread of each transact (`WinFsp::transact`), and tells
            /// the asker its outcome; then waits on one read of `rx`, its
            /// stop pipe, beside the outcome of the serve: the stop stops
            /// the volume through `WinFsp::quiesce` from this thread, so the
            /// transact the driver holds ends and the volume owner removes
            /// the drive and closes the volume and its link; then the worker
            /// joins, its end reaches the owner on `queue`, and the read of
            /// the stop pipe runs to its end before the receiver closes.
            async fn drive(
                asked: Asked,
                letter: String,
                rx: TypedRx<Result<()>>,
                queue: TypedTx<Option<Order>, RawFd>,
            ) -> Result<()> {
                let Asked {
                    address,
                    serial,
                    root,
                    mounted,
                } = asked;
                let id = rx.as_raw_fd();
                let volumes = pipe::pipe2(REPLIES).await?;
                let ends = pipe::pipe2(REPLIES).await?;
                let owned = Owned {
                    address,
                    serial,
                    letter,
                    root,
                    volumes: volumes.tx,
                    ends: ends.tx,
                };
                let opened = async {
                    let pool = Self::pool(owned).await;
                    let volume = volumes.rx.next().await;
                    let closed = volumes.rx.close().await;
                    let pool = pool?;
                    closed?;
                    Ok::<_, Error>((pool, volume??))
                };
                let (pool, volume) = match opened.await {
                    Ok(opened) => opened,
                    Err(error) => {
                        let ended = ends.rx.close().await;
                        let shut = queue.send(Some(Order::Shut(id, Some(*error.kind())))).await;
                        let _ = rx.next().await; // the stop itself: a closed end
                        let closed = rx.close().await;
                        let told = mounted.send(Err(error)).await;
                        return ended.and(shut).and(closed).and(told);
                    }
                };
                let told = mounted.send(Ok(())).await;
                let (served, shut) =
                    {
                        let mut stopped = pin!(rx.next().fuse());
                        let mut serving = pin!(ends.rx.next().fuse());
                        let served =
                            match select(serving.as_mut(), stopped.as_mut())
                                .await
                            {
                                Either::Left((served, _)) => served,
                                Either::Right((_, serving)) => {
                                    let halted = WinFsp::quiesce(volume).await;
                                    halted.and(serving.await)
                                }
                            };
                        drop(pool);
                        let fault = served.as_ref().err().map(|error| *error.kind());
                        let shut = queue.send(Some(Order::Shut(id, fault))).await;
                        if !stopped.is_terminated() {
                            let _ = stopped.await; // the stop itself: a closed end
                        }
                    };
                let ended = ends.rx.close().await;
                let closed = rx.close().await;
                told.and(shut).and(ended).and(closed)?;
                served?
            }

            /// The worker of the volume owner of a drive, one local thread of
            /// `PoolBuilder` of wasm-direct-core on the default runtime
            /// builder, with `owned` handed to it.
            async fn pool(owned: Owned) -> Result<ThreadPool<Owned>> {
                let rt = RuntimeBuilder::try_default()?;
                let pool = PoolBuilder {
                    cpu_affinity: false,
                    max_local_threads: THREADS,
                    rt,
                };
                let pool = pool.build(Self::own).await?;
                pool.send(owned).await?;
                Ok(pool)
            }

            /// The work of the volume owner of a drive on its worker: opens
            /// the volume with its drive letter and its link to the mounts at
            /// `LOCAL`, hands the descriptor of the volume back, serves the
            /// root until the stop of the volume ends the serve, and hands
            /// its outcome back.
            async fn own(args: ThreadArgs<Owned>) -> Result<()> {
                let Owned {
                    address,
                    serial,
                    letter,
                    root,
                    volumes,
                    ends,
                } = args.signal.next().await?;
                let opened = async {
                    let verb = Self::register_eject_verb(&letter)?;
                    let mut volume = WinFsp::open(serial).await?;
                    let linked = match volume.mount(&letter) {
                        Ok(()) => Link::open(address).await,
                        Err(error) => Err(error),
                    };
                    match linked {
                        Ok(link) => Ok((volume, link, verb)),
                        Err(error) => volume.close().await.and(Err(error)),
                    }
                };
                let (volume, link, verb) = match opened.await {
                    Ok(opened) => opened,
                    Err(error) => {
                        let sent = volumes.send(Err(error)).await;
                        let closed = volumes.close().await;
                        return closed.and(ends.close().await).and(sent);
                    }
                };
                let sent = volumes.send(Ok(volume.volume())).await;
                let closed = volumes.close().await;
                let served = volume.serve(link, &root).await;
                drop(verb);
                let ended = ends.send(served).await;
                let shut = ends.close().await;
                sent.and(closed).and(ended).and(shut)
            }

            /// The highest free drive letter reported by Windows whose root
            /// also answers `NotFound`. Skip live controller drives before
            /// probing their roots because this thread serves those drives.
            async fn letter(drives: &[(Drive, String)]) -> Result<String> {
                let assigned = assigned_drive_letters()?;
                // GetLogicalDrives maps bit 0 to A and bit 25 to Z.
                for letter in (b'A'..=b'Z').rev() {
                    if assigned & (1 << (letter - b'A')) != 0 {
                        continue;
                    }
                    let letter = format!("{}{COLON}", char::from(letter));
                    if drives.iter().any(|(drive, _)| drive.target == letter) {
                        continue;
                    }
                    let root =
                        PathBuf::try_from(format!("{letter}{BACKSLASH}"))?;
                    if let Err(error) = builtins::fs::statx(&root).await
                        && *error.kind() == ErrorKind::NotFound
                    {
                        return Ok(letter);
                    }
                }
                bail!(NotFound, "a free drive letter")
            }

            /// The reach of a path for the file works of the controller: it
            /// asks the owner for the live drives through a detached sending
            /// end of its pipe and answers the path `place` gives beside
            /// them.
            pub fn reach(
                &self,
            ) -> impl AsyncFn(PathBuf) -> Result<PathBuf> + Copy + use<>
            {
                let queue = self.queue.tx.detach();
                async move |path| Self::place(path, &Self::list(&queue).await?)
            }

            /// Serves one mount for the request `handle` through `serve`,
            /// every command answered on this thread.
            async fn link(
                handle: HttpHandle,
                queue: TypedTx<Option<Order>, RawFd>,
            ) -> Result<HttpResponse> {
                Self::serve(handle, queue, Self::answer).await
            }

            // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각
            // 반응하고"
            /// Answers the command of `message` into `completion` through
            /// `Controller`, resolving paths that begin with a drive letter
            /// and colon against the live drives the owner on `queue`
            /// reports, so no work waits on a drive its own runtime serves.
            async fn answer(
                controller: &mut Controller,
                message: &Rc<Vec<u8>>,
                _: u64,
                completion: &mut Vec<u8>,
                queue: &TypedTx<Option<Order>, RawFd>,
            ) -> Result<()> {
                let reach = async |path: PathBuf| {
                    let lettered = matches!(
                        path.as_bytes(),
                        [letter, colon, ..]
                            if letter.is_ascii_alphabetic()
                                && char::from(*colon) == COLON
                    );
                    if !lettered {
                        return Ok(path);
                    }
                    let drives = Self::list(queue).await?;
                    Self::place(path, &drives)
                };
                controller.answer(message, completion, &reach).await
            }

            /// The path that reaches `path` with zero crossings of a live
            /// drive of `drives`: a path on the letter of a drive, in any
            /// case of the letter, goes on at the root of its volume; every
            /// other path answers as it stands.
            fn place(
                path: PathBuf,
                drives: &[(Drive, String)],
            ) -> Result<PathBuf> {
                for (drive, root) in drives {
                    let size = drive.target.len();
                    let (Some(head), Some(rest)) =
                        (path.get(..size), path.get(size..))
                    else {
                        continue;
                    };
                    if head.eq_ignore_ascii_case(&drive.target)
                        && (rest.is_empty() || rest.starts_with(SEPARATORS))
                    {
                        return PathBuf::try_from(format!("{root}{rest}"));
                    }
                }
                Ok(path)
            }
        }
    }
    target_os = "macos" => {}
    _ => {
        use wasm_direct_core::error::bail;

        impl Mount {
            // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각
            // 반응하고"
            /// The reach of a path for the file works of the controller: the
            /// drives of this platform stand in the work of the mount cell,
            /// so every path answers as it stands.
            pub fn reach(
                &self,
            ) -> impl AsyncFn(PathBuf) -> Result<PathBuf> + Copy + use<>
            {
                async |path| Ok(path)
            }

            /// Serves one mount for the request `handle` through `serve`,
            /// every command answered on this thread.
            async fn link(
                handle: HttpHandle,
                queue: TypedTx<Option<Order>, RawFd>,
            ) -> Result<HttpResponse> {
                Self::serve(handle, queue, Self::answer).await
            }

            /// Answers the command of `message` into `completion` through
            /// `Controller`; the drives of this platform stand in the work
            /// of the mount cell, so every path goes as it stands.
            async fn answer(
                controller: &mut Controller,
                message: &Rc<Vec<u8>>,
                _: u64,
                completion: &mut Vec<u8>,
                _: &TypedTx<Option<Order>, RawFd>,
            ) -> Result<()> {
                let same =
                    async |path: PathBuf| -> Result<PathBuf> { Ok(path) };
                controller.answer(message, completion, &same).await
            }

            // 교시: "Windows 에서는 D: 와 같이 드라이브로, Linux 에서는 gvfs
            // 를 우선 사용하되 없으면 /run (root) 혹은 /run/user/<uid> (user)
            // 등에서 적절한 하위 디렉토리 구성을 하여 마운트하라."
            /// The drive of this platform stands in the work of the mount
            /// cell, so a mount answers `Unsupported`.
            async fn start(
                _: &HttpHandle,
                _: &TypedTx<Option<Order>, RawFd>,
            ) -> Result<Drive> {
                bail!(Unsupported, "a drive of this platform")
            }
        }
    }
}

#[cfg(test)]
mod cases {
    use alloc::{string::String, vec, vec::Vec};
    use core::net::SocketAddr;

    use wasm_direct_core::{
        RuntimeBuilder,
        builtins::{self, pipe},
        clap::Command,
        default::TryDefault,
        error::ErrorKind,
        fd::{AsRawFd, OwnedFd, RawFd},
        futures::future::join3,
        pipe::TypedPipe2,
        result::Result,
        sys::device::nvme::squeue::NvmeCommandOpcode,
    };
    use wasm_direct_fs_websocket::{
        command::Command as Entry, completion::Completion,
    };
    use wasm_direct_http::{
        HttpClient, HttpRoutePattern, HttpServer, StaticHttpRouter,
        WebSocketFrame,
    };

    use super::{
        Mount,
        consts::{BINARY, DRIVES, ID, KEEP, ROUTE},
    };

    /// The status of a drive of a resource the machine lacks: `NotFound` on
    /// Linux and Windows, and `Unsupported` where the drive of the platform
    /// stands in the work of the mount cell (`HttpHandle::status_of`,
    /// `server.rs:248`).
    const ABSENT: u16 = cfg_select! {
        any(target_os = "linux", windows) => 404,
        _ => 501,
    };

    /// The handshake of the mount driver (RFC 6455 clause 4.1 with the key
    /// of its clause 1.3): the client of wasm-direct-http names `Keep-Alive`
    /// and its wire form `close` in `connection` ahead of any header of the
    /// caller (`client.rs:105-109`, `wire.rs:48-66`), so the case writes the
    /// head itself.
    const HANDSHAKE: &[u8] = b"GET /v1/mount HTTP/1.1\r\nHost: 127.0.0.1\r\n\
        Connection: Upgrade\r\nUpgrade: websocket\r\n\
        Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
        Sec-WebSocket-Version: 13\r\n\r\n";

    /// The answer of the handshake: 101 with the accept value RFC 6455
    /// clause 1.3 gives for its key.
    const UPGRADED: &[u8] = b"HTTP/1.1 101\r\nUpgrade: websocket\r\n\
        Connection: Upgrade\r\n\
        Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";

    /// The closing frame of a mount at the stop: a final close frame with
    /// zero payload (RFC 6455 clause 5.5.1).
    const CLOSING: [u8; 2] = [0x88, 0x00];

    /// Connects to `address` and upgrades the connection to a mount.
    async fn upgrade(address: SocketAddr) -> Result<OwnedFd> {
        let socket = builtins::socket::connect_tcp(address).await?;
        let fd = socket.as_raw_fd();
        builtins::socket::send_exact(Vec::from(HANDSHAKE), fd).await?;
        let mut upgraded = [0; UPGRADED.len()];
        builtins::socket::recv_buf_exact(fd, &mut upgraded).await?;
        assert_eq!(upgraded, UPGRADED);
        Ok(socket)
    }

    /// Sends one command of `opcode` over `path` at `offset` for `length` in
    /// a binary message on the upgraded connection `fd` and answers the
    /// payload of the message that comes back, a final binary frame of fewer
    /// than 126 bytes.
    async fn ask(
        fd: RawFd,
        opcode: NvmeCommandOpcode,
        path: &str,
        offset: u64,
        length: u32,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let mut message = Vec::new();
        Entry::new(opcode, 7, path, offset, length, data)?.encode(&mut message);
        WebSocketFrame::new(BINARY, &message).send(fd).await?;
        let mut head = [0; 2];
        builtins::socket::recv_buf_exact(fd, &mut head).await?;
        assert_eq!((head[0], head[1] < 126), (0x80 | BINARY, true));
        let mut payload = vec![0; usize::from(head[1])];
        builtins::socket::recv_buf_exact(fd, &mut payload).await?;
        Ok(payload)
    }

    /// The commands of one mount driver over its WebSocket to `address`:
    /// each answers its completion, and a text message out of form ends the
    /// connection.
    async fn mount(address: SocketAddr) -> Result<Vec<Vec<u8>>> {
        let socket = upgrade(address).await?;
        let fd = socket.as_raw_fd();
        let (directory, file) = (".mount-case", ".mount-case/a");
        let mut answers = Vec::new();
        answers.push(
            ask(fd, Entry::DIRECTORY, directory, KEEP, 0o750, &[]).await?,
        );
        answers.push(ask(fd, Entry::CREATE, file, KEEP, 0o640, &[]).await?);
        answers.push(ask(fd, Entry::WRITE, file, 0, 4, b"pond").await?);
        answers.push(ask(fd, Entry::READ, file, 0, 4, &[]).await?);
        answers.push(ask(fd, Entry::REMOVE, file, 0, 4, &[]).await?);
        answers.push(ask(fd, Entry::REMOVE, directory, 0, 4, &[]).await?);
        answers.push(ask(fd, Entry::READ, file, 0, 4, &[]).await?);
        WebSocketFrame::new(0x1, b"pond").send(fd).await?;
        let mut head = [0; 2];
        let ended = builtins::socket::recv_buf_exact(fd, &mut head).await;
        assert!(ended.is_err());
        socket.close().await?;
        Ok(answers)
    }

    /// The two mounts of the case to `address`: the commands of the first,
    /// then a live mount that meets the stop of its owner through `stop`,
    /// its command answering and the stop bringing its closing frame.
    async fn drive<S>(
        address: SocketAddr,
        stop: S,
    ) -> Result<(Vec<Vec<u8>>, Vec<u8>)>
    where
        S: Future<Output = Result<()>>,
    {
        let answers = mount(address).await?;
        let socket = upgrade(address).await?;
        let fd = socket.as_raw_fd();
        let answer = ask(fd, Entry::READ, ".mount-case/b", 0, 4, &[]).await?;
        stop.await?;
        let mut closing = [0; CLOSING.len()];
        builtins::socket::recv_buf_exact(fd, &mut closing).await?;
        assert_eq!(closing, CLOSING);
        socket.close().await?;
        Ok((answers, answer))
    }

    /// The switch stands only when given, and without it the owner stays
    /// closed; over one upgraded connection a directory and a file come to
    /// be, a write lands, a read answers its bytes, the file and the
    /// directory end, a read of the absent file answers the fault
    /// `NotFound`, and a text message ends the connection; over a second one
    /// a live mount answers, the stop of the owner brings its closing frame,
    /// and the owner ends with it. The case serves each connection to its
    /// end in place, so it ends with every work of the connections done.
    #[test]
    fn mount_over_a_websocket() {
        let command = || Mount::switch(Command::new(ID));
        let off = command().try_get_matches_from([ID]).unwrap();
        assert!(!off.get_flag(ID));
        let on = command().try_get_matches_from([ID, "--mount"]).unwrap();
        assert!(on.get_flag(ID));

        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], 17_326));
        runtime.block_on(async {
            let log: TypedPipe2<String> = pipe::pipe2(1).await.unwrap();
            assert!(
                Mount::open(&off, log.tx.detach()).await.unwrap().is_none()
            );
            let mount =
                Mount::open(&on, log.tx.detach()).await.unwrap().unwrap();
            let root: TypedPipe2<Result<()>> = pipe::pipe2(1).await.unwrap();
            let router = StaticHttpRouter::<&str>::default();
            let mut server = HttpServer::bind_with_router(address, 8, router)
                .await
                .unwrap();
            let route = HttpRoutePattern::from_static(ROUTE);
            let queue = mount.queue.tx.detach();
            server.register(ROUTE, route, move || {
                Some(move |handle| Mount::serve(handle, queue, Mount::answer))
            });
            let stop = mount.stop();
            let owner = mount.run(root.tx.detach(), Some(async || Ok(())));
            let server = async move {
                for _ in 0..2 {
                    let fd = server.accept().await?.unwrap();
                    server.handle_raw_once(fd.as_raw_fd()).await;
                    fd.close().await?;
                }
                server.close().await
            };
            let driver = drive(address, stop);
            let (server, driver, owner) = join3(server, driver, owner).await;
            server.unwrap();
            owner.unwrap();
            let (answers, answer) = driver.unwrap();
            let completions: Vec<_> = answers
                .iter()
                .map(|answer| Completion::decode(answer).unwrap())
                .collect();
            for completion in &completions[..6] {
                assert_eq!(completion.cid(), 7);
                completion.status().unwrap();
            }
            assert_eq!(completions[3].data(), b"pond");
            let fault = completions[6].status().unwrap_err();
            assert_eq!(*fault.kind(), ErrorKind::NotFound);
            let fault = Completion::decode(&answer).unwrap().status();
            assert_eq!(*fault.unwrap_err().kind(), ErrorKind::NotFound);
            root.rx.close().await.unwrap();
            root.tx.close().await.unwrap();
        })
    }

    /// Asks `/v1/mounts` of `address` once: the listing, then a drive of a
    /// resource the machine lacks, each over a connection of its own.
    async fn drives(address: SocketAddr) -> Result<[(u16, Vec<u8>); 2]> {
        let mut client = HttpClient::connect(address).await?;
        let listed = client.get("/v1/mounts").send().await?.response().await?;
        let listed = (listed.status(), listed.body().await?);
        client.close().await?;
        let mut client = HttpClient::connect(address).await?;
        let path = "/v1/mounts?resource=00000000-0000-0000-0000-000000000000";
        let absent = client.post(path).send().await?.response().await?;
        let absent = (absent.status(), absent.body().await?);
        client.close().await?;
        Ok([listed, absent])
    }

    /// With zero drives `GET /v1/mounts` answers an empty list in JSON, and a
    /// drive of a resource the machine lacks answers its status with zero
    /// bytes; the stop then ends the owner at once. The case serves each
    /// connection to its end in place, so it ends with every work of the
    /// connections done.
    #[test]
    fn drives_of_the_machine() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], 17_329));
        let on = Mount::switch(Command::new(ID))
            .try_get_matches_from([ID, "--mount"])
            .unwrap();
        runtime.block_on(async {
            let log: TypedPipe2<String> = pipe::pipe2(1).await.unwrap();
            let mount =
                Mount::open(&on, log.tx.detach()).await.unwrap().unwrap();
            let root: TypedPipe2<Result<()>> = pipe::pipe2(1).await.unwrap();
            let router = StaticHttpRouter::<&str>::default();
            let mut server = HttpServer::bind_with_router(address, 8, router)
                .await
                .unwrap();
            let route = HttpRoutePattern::from_static(DRIVES);
            let queue = mount.queue.tx.detach();
            server.register(DRIVES, route, move || {
                Some(move |handle| Mount::drives(handle, queue))
            });
            let stop = mount.stop();
            let owner = mount.run(root.tx.detach(), Some(async || Ok(())));
            let server = async move {
                for _ in 0..2 {
                    let fd = server.accept().await?.unwrap();
                    server.handle_raw_once(fd.as_raw_fd()).await;
                    fd.close().await?;
                }
                server.close().await
            };
            let asked = async {
                let answers = drives(address).await;
                stop.await?;
                answers
            };
            let (server, asked, owner) = join3(server, asked, owner).await;
            server.unwrap();
            owner.unwrap();
            let [listed, absent] = asked.unwrap();
            assert_eq!(listed, (200, Vec::from(*b"[]")));
            assert_eq!(absent, (ABSENT, Vec::new()));
            root.rx.close().await.unwrap();
            root.tx.close().await.unwrap();
        })
    }

    cfg_select! {
        any(windows, all(target_os = "linux", feature = "update")) => {
            use core::time::Duration;

            /// The pause of the sleep of the eDMA runtime between two reads
            /// of the status of a process of a case.
            const PAUSE: Duration = Duration::from_millis(20);

            /// The reads of the status of a process of a case, 30 s of
            /// `PAUSE` at most.
            const READS: u32 = 1_500;

            /// The status the process work of wasm-direct-core reads while
            /// its process runs.
            const RUNNING: i32 = -1;

            /// The exit code of the process `id` once it ends, in the form
            /// of the wait of the blocking kind of wasm-direct-core
            /// (`edma/blocking/process.rs:231-247`) with the sleep of the
            /// eDMA runtime in place of the sleep of its thread: one status
            /// read every `PAUSE`, `TimedOut` after `READS` reads, so no
            /// wait holds the thread of the runtime.
            async fn exit_code(id: u64) -> Result<i32> {
                for _ in 0..READS {
                    let code = builtins::process::status(id).await?;
                    if code != RUNNING {
                        return Ok(code);
                    }
                    builtins::time::sleep(PAUSE).await?;
                }
                Err(ErrorKind::TimedOut.into())
            }
        }
        _ => {}
    }

    cfg_select! {
        target_os = "linux" => {
            use alloc::format;

            use wasm_direct_console::{
                mount::Mount as Drive, mount_state::MountState,
            };
            use wasm_direct_core::{
                fd::FromRawFd, fs::DIR_MODE, future::spawn_local,
                futures::future::join, path::PathBuf, pipe::Pipe2,
                print::println, serde::BytesDeserialize,
            };
            use wasm_direct_fs_driver::{fuse::Fuse, link::Link};

            use super::{
                Handover, Order,
                consts::{HAND, LOCAL, NAMESPACE, SLASH, STOP},
            };

            /// The ground of the os item fcntl(2): a child of
            /// `builtins::process::spawn` that runs `test -e
            /// /proc/self/fd/<fd>` exits 1 for the descriptor of an eDMA
            /// open, which carries `O_CLOEXEC`, and 0 once `Mount::inherit`
            /// cleared its flags, so the release that follows holds the
            /// /dev/fuse descriptor of each drive.
            #[cfg(feature = "update")]
            #[test]
            fn a_drive_device_reaches_the_release_that_follows() {
                use wasm_direct_core::fs::File;

                let builder = RuntimeBuilder::try_default().unwrap();
                let runtime = builder.build_local().unwrap();
                runtime.block_on(async {
                    let path = PathBuf::try_from(".mount-inherit").unwrap();
                    let file = File::create(&path, false).await.unwrap();
                    let probe = format!("/proc/self/fd/{}", file.as_raw_fd());
                    let test = crate::os::system_program("test").await.unwrap();
                    let probe = async || {
                        let arguments = ["-e", probe.as_str()];
                        let id = builtins::process::spawn(
                            &test,
                            &arguments,
                            ".",
                            "",
                            "",
                        );
                        let id = id.await.unwrap();
                        let status = exit_code(id).await;
                        builtins::process::release(id).await.unwrap();
                        status.unwrap()
                    };
                    let before = probe().await;
                    Mount::inherit(file.as_raw_fd()).unwrap();
                    let after = probe().await;
                    file.close().await.unwrap();
                    builtins::fs::unlink(&path).await.unwrap();
                    println!("BEFORE {before} AFTER {after}");
                    assert_eq!((before, after), (1, 0));
                })
            }

            /// A live drive handed to the release that follows: the drive
            /// over the mounts of the owner answers `/v1/hand` with its
            /// console `Mount`, the root of its volume, its /dev/fuse
            /// descriptor and its state, the root owner takes `Ok(())`, and
            /// the device, adopted through `Fuse::adopt` with a link of its
            /// own, serves a directory made at the resource; the drive that
            /// opens goes to the change of the drives, a pipe of the case.
            /// The case runs as the superuser and serves each connection in a
            /// work of its own, so the link of the drive and the hand stand
            /// at once.
            #[test]
            fn a_drive_handed_to_the_release_that_follows() {
                let builder = RuntimeBuilder::try_default().unwrap();
                let runtime = builder.build_local().unwrap();
                let address = SocketAddr::from(([127, 0, 0, 1], 17_335));
                let on = Mount::switch(Command::new(ID))
                    .try_get_matches_from([ID, "--mount"])
                    .unwrap();
                let (root, point) = (".mount-hand", ".mount-hand-point");
                let at = |path: &str, name: &str| {
                    PathBuf::try_from(format!("{path}/{name}")).unwrap()
                };
                runtime.block_on(async {
                    for directory in [root, point] {
                        let directory = PathBuf::try_from(directory).unwrap();
                        builtins::fs::mkdir(&directory, DIR_MODE, false)
                            .await
                            .unwrap();
                    }
                    let log: TypedPipe2<String> = pipe::pipe2(1).await.unwrap();
                    let mount = Mount::open(&on, log.tx.detach())
                        .await
                        .unwrap()
                        .unwrap();
                    let rooted: TypedPipe2<Result<()>> =
                        pipe::pipe2(1).await.unwrap();
                    let router = StaticHttpRouter::<&str>::default();
                    let mut server =
                        HttpServer::bind_with_router(address, 8, router)
                            .await
                            .unwrap();
                    let queue = mount.queue.tx.detach();
                    let route = HttpRoutePattern::from_static(ROUTE);
                    server.register(ROUTE, route, move || {
                        Some(move |handle| {
                            Mount::serve(handle, queue, Mount::answer)
                        })
                    });
                    let sender = rooted.tx.detach();
                    let route = HttpRoutePattern::from_static(HAND);
                    server.register(HAND, route, move || {
                        Some(move |handle| Mount::hand(handle, queue, sender))
                    });
                    let stop = mount.stop();
                    let changes: TypedPipe2<()> = pipe::pipe2(2).await.unwrap();
                    let changed = changes.tx.detach();
                    let drives = async move || changed.send(()).await;
                    let owner = mount.run(rooted.tx.detach(), Some(drives));
                    let server = async move {
                        let mut works = Vec::new();
                        for _ in 0..3 {
                            let fd = server.accept().await?.unwrap();
                            let work = server.handle_raw_once(fd.as_raw_fd());
                            works.push((spawn_local(work), fd));
                        }
                        for (work, fd) in works {
                            work.await;
                            fd.close().await?;
                        }
                        server.close().await
                    };
                    let drive = async {
                        let link = Link::open(address).await?;
                        let fuse =
                            Fuse::mount(link, root, point, [0, 0]).await?;
                        let Pipe2 { rx, tx } = pipe::pipe2(STOP).await?;
                        let id = rx.as_raw_fd();
                        let open = Order::Open(id, tx, Some(live(point, root)));
                        queue.send(Some(open)).await?;
                        let order = Order::Drive(fuse, String::from(point), rx);
                        queue.send(Some(order)).await?;
                        let mut client = HttpClient::connect(address).await?;
                        let handed = client.post("/v1/hand").send().await?;
                        let handed = handed.response().await?;
                        let status = handed.status();
                        let body = handed.body().await?;
                        client.close().await?;
                        let mut handed: Vec<Handover> =
                            body.parse_json_bytes().await?;
                        let ended = rooted.rx.next().await?;
                        let handed_one =
                            handed.pop().ok_or(ErrorKind::NotFound);
                        let (drive, volume, device, state) = handed_one?;
                        // SAFETY: the drive leaves its device open for the
                        // release that follows.
                        let device = unsafe { OwnedFd::from_raw_fd(device) }?;
                        let link = Link::open(address).await?;
                        let fuse = Fuse::adopt(device, &state, link).await?;
                        let used = async {
                            let made = at(point, "d");
                            builtins::fs::mkdir(&made, DIR_MODE, false).await?;
                            let stands =
                                builtins::fs::statx(&at(root, "d")).await;
                            builtins::fs::rmdir(&made).await?;
                            Fuse::unmount(point).and(stands)
                        };
                        let (served, used) = join(fuse.serve(), used).await;
                        served.and(used)?;
                        let handed = (drive.target, volume, handed.len());
                        stop.await.map(|()| (status, handed, ended))
                    };
                    let (server, drive, owner) =
                        join3(server, drive, owner).await;
                    for directory in [point, root] {
                        let directory = PathBuf::try_from(directory).unwrap();
                        builtins::fs::rmdir(&directory).await.unwrap();
                    }
                    server.unwrap();
                    owner.unwrap();
                    let (status, handed, ended) = drive.unwrap();
                    println!("HANDED {status} {handed:?} {ended:?}");
                    assert_eq!(status, 200);
                    let drive = (String::from(point), String::from(root), 0);
                    assert_eq!(handed, drive);
                    ended.unwrap();
                    changes.rx.next().await.unwrap();
                    changes.rx.close().await.unwrap();
                    changes.tx.close().await.unwrap();
                    rooted.rx.close().await.unwrap();
                    rooted.tx.close().await.unwrap();
                })
            }

            /// The drives of the controller before this one taken by the
            /// owner of the release that follows: its first order, the
            /// connection to the controller before it, asks `/v1/hand`
            /// there, reads that connection to its end, and adopts the drive
            /// whose /dev/fuse descriptor it holds through a link of its own
            /// to the local address; the drive serves a directory made at
            /// the resource, and the stop of that owner unmounts it and
            /// removes its directory. The case runs as the superuser and
            /// serves the local address.
            #[test]
            fn drives_taken_from_the_controller_before() {
                let builder = RuntimeBuilder::try_default().unwrap();
                let runtime = builder.build_local().unwrap();
                let before = SocketAddr::from(([127, 0, 0, 1], 17_336));
                let on = Mount::switch(Command::new(ID))
                    .try_get_matches_from([ID, "--mount"])
                    .unwrap();
                let (root, point) = (".mount-take", ".mount-take-point");
                let at = |path: &str, name: &str| {
                    PathBuf::try_from(format!("{path}/{name}")).unwrap()
                };
                runtime.block_on(async {
                    for directory in [root, point] {
                        let directory = PathBuf::try_from(directory).unwrap();
                        builtins::fs::mkdir(&directory, DIR_MODE, false)
                            .await
                            .unwrap();
                    }
                    let log: TypedPipe2<String> = pipe::pipe2(1).await.unwrap();
                    let mount = Mount::open(&on, log.tx.detach())
                        .await
                        .unwrap()
                        .unwrap();
                    let taker = Mount::open(&on, log.tx.detach())
                        .await
                        .unwrap()
                        .unwrap();
                    let rooted: TypedPipe2<Result<()>> =
                        pipe::pipe2(1).await.unwrap();
                    let router = StaticHttpRouter::<&str>::default();
                    let mut server =
                        HttpServer::bind_with_router(before, 8, router)
                            .await
                            .unwrap();
                    let queue = mount.queue.tx.detach();
                    let route = HttpRoutePattern::from_static(ROUTE);
                    server.register(ROUTE, route, move || {
                        Some(move |handle| {
                            Mount::serve(handle, queue, Mount::answer)
                        })
                    });
                    let sender = rooted.tx.detach();
                    let route = HttpRoutePattern::from_static(HAND);
                    server.register(HAND, route, move || {
                        Some(move |handle| Mount::hand(handle, queue, sender))
                    });
                    let router = StaticHttpRouter::<&str>::default();
                    let mut local =
                        HttpServer::bind_with_router(LOCAL, 8, router)
                            .await
                            .unwrap();
                    let taken = taker.queue.tx.detach();
                    let route = HttpRoutePattern::from_static(ROUTE);
                    local.register(ROUTE, route, move || {
                        Some(move |handle| {
                            Mount::serve(handle, taken, Mount::answer)
                        })
                    });
                    let stops = (mount.stop(), taker.stop());
                    let owners = join(
                        mount.run(rooted.tx.detach(), Some(async || Ok(()))),
                        taker.run(rooted.tx.detach(), Some(async || Ok(()))),
                    );
                    let server = async move {
                        let mut works = Vec::new();
                        for _ in 0..2 {
                            let fd = server.accept().await?.unwrap();
                            let work = server.handle_raw_once(fd.as_raw_fd());
                            works.push((spawn_local(work), fd));
                        }
                        for (work, fd) in works {
                            work.await;
                            fd.close().await?;
                        }
                        server.close().await?;
                        let fd = local.accept().await?.unwrap();
                        local.handle_raw_once(fd.as_raw_fd()).await;
                        fd.close().await?;
                        local.close().await
                    };
                    let drive = async {
                        let link = Link::open(before).await?;
                        let fuse =
                            Fuse::mount(link, root, point, [0, 0]).await?;
                        let Pipe2 { rx, tx } = pipe::pipe2(STOP).await?;
                        let id = rx.as_raw_fd();
                        let open = Order::Open(id, tx, Some(live(point, root)));
                        queue.send(Some(open)).await?;
                        let order = Order::Drive(fuse, String::from(point), rx);
                        queue.send(Some(order)).await?;
                        let predecessor =
                            builtins::socket::connect_tcp(before).await?;
                        taken.send(Some(Order::Take(predecessor))).await?;
                        let ended = rooted.rx.next().await?;
                        let made = at(point, "d");
                        builtins::fs::mkdir(&made, DIR_MODE, false).await?;
                        let stands = builtins::fs::statx(&at(root, "d")).await;
                        builtins::fs::rmdir(&made).await?;
                        let drives = Mount::list(&taken).await?.len();
                        stops.1.await?;
                        stops.0.await?;
                        let point = PathBuf::try_from(point)?;
                        let left = builtins::fs::statx(&point).await.is_ok();
                        stands.map(|_| (ended, drives, left))
                    };
                    let (server, drive, (owner, taker)) =
                        join3(server, drive, owners).await;
                    let root = PathBuf::try_from(root).unwrap();
                    builtins::fs::rmdir(&root).await.unwrap();
                    server.unwrap();
                    owner.unwrap();
                    taker.unwrap();
                    let (ended, drives, left) = drive.unwrap();
                    println!("TAKEN {ended:?} {drives} {left}");
                    ended.unwrap();
                    assert_eq!((drives, left), (1, false));
                    rooted.rx.close().await.unwrap();
                    rooted.tx.close().await.unwrap();
                })
            }

            /// A live drive at `target` over the volume at `root`.
            fn live(target: &str, root: &str) -> (Drive, String) {
                let drive = Drive {
                    id: String::new(),
                    path: String::new(),
                    peer: None,
                    resource: String::new(),
                    state: MountState::MOUNTED,
                    target: String::from(target),
                };
                (drive, String::from(root))
            }

            /// The walk of `path` beside `drives`, as text.
            async fn walk(
                path: &str,
                drives: &[(Drive, String)],
            ) -> Result<String> {
                let walked = Mount::walk(PathBuf::try_from(path)?, drives);
                let walked = walked.await?;
                let walked: &str = &walked;
                Ok(String::from(walked))
            }

            /// Beside a drive at `.mount-walk/drive` of the working
            /// directory over the volume at `.mount-walk/volume/`, a path
            /// inside the target goes on at the root of the volume, through
            /// `..`, `.`, a trailing slash and the links `/proc/self` and
            /// `/proc/<pid>/root` too; a root that holds the target walks
            /// through it again; a relative path, every path while no drive
            /// lives, and every path whose walk meets no drive, an absent
            /// name or 42 links among them, answers as it stands; past the
            /// drive, a name the machine lacks answers `NotFound` and 42
            /// links answer `InvalidInput`.
            #[test]
            fn walk_past_drives_and_links() {
                let builder = RuntimeBuilder::try_default().unwrap();
                let runtime = builder.build_local().unwrap();
                runtime.block_on(async {
                    let cwd = PathBuf::try_from("/proc/self/cwd").unwrap();
                    let cwd = builtins::fs::read_link(&cwd).await.unwrap();
                    let cwd: &str = &cwd;
                    let case = format!("{cwd}/.mount-walk");
                    let volume = format!("{case}/volume");
                    let b = PathBuf::try_from(format!("{volume}/b")).unwrap();
                    builtins::fs::mkdir(&b, DIR_MODE, true).await.unwrap();
                    let target = format!("{case}/drive");
                    let drives = [live(&target, &format!("{volume}/"))];
                    let inside = format!("{target}/b");
                    let back = format!("{volume}/../drive/./b/");
                    let linked = format!("/proc/self/root{target}/b");
                    let absent = format!("{case}/absent/b");
                    let looped = "/proc/self/root".repeat(21);
                    let walked = [
                        walk(&inside, &drives).await,
                        walk(&target, &drives).await,
                        walk(&back, &drives).await,
                        walk(&linked, &drives).await,
                        walk("a/b", &drives).await,
                        walk(&absent, &[]).await,
                        walk(&absent, &drives).await,
                        walk(&looped, &drives).await,
                    ];
                    let nested = [live(&target, &format!("{case}/"))];
                    let twice = format!("{target}/drive/volume");
                    let nested = walk(&twice, &nested).await;
                    let lacked = format!("{target}/absent");
                    let lacked = walk(&lacked, &drives).await;
                    let up = "/..".repeat(volume.matches(SLASH).count());
                    let past = format!("{target}{up}{looped}");
                    let past = walk(&past, &drives).await;
                    builtins::fs::rmdir(&b).await.unwrap();
                    let volume = PathBuf::try_from(volume.as_str()).unwrap();
                    builtins::fs::rmdir(&volume).await.unwrap();
                    let case = PathBuf::try_from(case.as_str()).unwrap();
                    builtins::fs::rmdir(&case).await.unwrap();
                    let volume: &str = &volume;
                    let b: &str = &b;
                    let walked: Vec<_> =
                        walked.into_iter().map(Result::unwrap).collect();
                    let expected: [&str; 8] =
                        [b, volume, b, b, "a/b", &absent, &absent, &looped];
                    assert_eq!(walked, expected);
                    assert_eq!(nested.unwrap(), volume);
                    let lacked = lacked.unwrap_err();
                    assert_eq!(*lacked.kind(), ErrorKind::NotFound);
                    let past = past.unwrap_err();
                    assert_eq!(*past.kind(), ErrorKind::InvalidInput);
                })
            }

            /// The placement of `path` beside `drives`, as text.
            fn place(path: &str, drives: &[(Drive, String)]) -> String {
                let path = PathBuf::try_from(path).unwrap();
                let placed = Mount::place(path, drives).unwrap();
                let placed: &str = &placed;
                String::from(placed)
            }

            /// Beside a drive at `/drive` over the volume at `/volume/`, a
            /// path inside the target goes on at the root of the volume
            /// with every name kept, the link `proc/self` among them, and
            /// through `..`, `.` and a trailing slash; a root that holds the
            /// target places through it again; a path that names the target
            /// through a link, a relative path, and every path while no
            /// drive lives, answers as it stands.
            #[test]
            fn place_past_drives_with_names_kept() {
                let drives = [live("/drive", "/volume/")];
                let nested = [live("/drive", "/")];
                let linked = "/proc/self/root/drive/b";
                let placed = [
                    place("/drive/proc/self/b", &drives),
                    place("/drive", &drives),
                    place("/volume/../drive/./b/", &drives),
                    place("/drive/drive/b", &nested),
                    place(linked, &drives),
                    place("a/b", &drives),
                    place("/drive/b", &[]),
                ];
                let expected = [
                    "/volume/proc/self/b",
                    "/volume",
                    "/volume/b",
                    "/b",
                    linked,
                    "a/b",
                    "/drive/b",
                ];
                assert_eq!(placed, expected);
            }

            /// Asks `/v1/namespace` of `address` once for a resource the
            /// machine lacks.
            async fn namespace(address: SocketAddr) -> Result<(u16, Vec<u8>)> {
                let mut client = HttpClient::connect(address).await?;
                let path = "/v1/namespace?resource=00000000-0000-0000-0000-000000000000";
                let absent = client.get(path).send().await?.response().await?;
                let absent = (absent.status(), absent.body().await?);
                client.close().await?;
                Ok(absent)
            }

            /// The namespace of a resource without an empty disk of the
            /// machine answers `NotFound` with zero bytes ahead of any
            /// upgrade; the stop then ends the owner at once.
            #[test]
            fn namespace_of_a_disk_the_machine_lacks() {
                let builder = RuntimeBuilder::try_default().unwrap();
                let runtime = builder.build_local().unwrap();
                let address = SocketAddr::from(([127, 0, 0, 1], 17_330));
                let on = Mount::switch(Command::new(ID))
                    .try_get_matches_from([ID, "--mount"])
                    .unwrap();
                runtime.block_on(async {
                    let log: TypedPipe2<String> = pipe::pipe2(1).await.unwrap();
                    let mount = Mount::open(&on, log.tx.detach())
                        .await
                        .unwrap()
                        .unwrap();
                    let root: TypedPipe2<Result<()>> =
                        pipe::pipe2(1).await.unwrap();
                    let router = StaticHttpRouter::<&str>::default();
                    let mut server =
                        HttpServer::bind_with_router(address, 8, router)
                            .await
                            .unwrap();
                    let route = HttpRoutePattern::from_static(NAMESPACE);
                    let queue = mount.queue.tx.detach();
                    server.register(NAMESPACE, route, move || {
                        Some(move |handle| Mount::namespace(handle, queue))
                    });
                    let stop = mount.stop();
                    let owner =
                        mount.run(root.tx.detach(), Some(async || Ok(())));
                    let server = async move {
                        let fd = server.accept().await?.unwrap();
                        server.handle_raw_once(fd.as_raw_fd()).await;
                        fd.close().await?;
                        server.close().await
                    };
                    let asked = async {
                        let answer = namespace(address).await;
                        stop.await?;
                        answer
                    };
                    let (server, asked, owner) =
                        join3(server, asked, owner).await;
                    server.unwrap();
                    owner.unwrap();
                    assert_eq!(asked.unwrap(), (ABSENT, Vec::new()));
                    root.rx.close().await.unwrap();
                    root.tx.close().await.unwrap();
                })
            }
        }
        windows => {
            use wasm_direct_core::{
                error::Error,
                fs::{DIR_MODE, File, FileOptions},
                path::PathBuf,
                pipe::TypedTx,
                thread::pool::{PoolBuilder, ThreadArgs},
            };
            use wasm_direct_fs_driver::{link::Link, winfsp::WinFsp};

            /// The serial number of the volume of the stop case.
            const SERIAL: u32 = 0x5044_4E44;

            /// The resource of the drive case on its controller.
            const RESOURCE: &str = ".winfsp-case";

            /// The file of the resource of the drive case.
            const FILE: &str = ".winfsp-case/a";

            /// The files that collect the output from each drive command.
            const OUTPUTS: [&str; 8] = [
                ".winfsp-case-dir",
                ".winfsp-case-type",
                ".winfsp-case-copy",
                ".winfsp-case-ren",
                ".winfsp-case-mkdir",
                ".winfsp-case-rd",
                ".winfsp-case-del",
                ".winfsp-case-last",
            ];

            /// The address of the mounts of the drive case.
            const ADDRESS: ([u8; 4], u16) = ([127, 0, 0, 1], 17_332);

            /// The bytes of the output of a command of the drive case the
            /// case reads at most.
            const PRINTED: u64 = 4_096;

            /// The bytes of the requests of one transact
            /// (`FSP_FSCTL_TRANSACT_BUFFER_SIZEMIN`).
            const REQUESTS: usize = 16_320;

            /// The messages of each reply pipe of the stop case.
            const REPLIES: i32 = 2;

            /// The reply pipes the volume owner of a case takes: the
            /// descriptor of its volume first, the outcome of its work after
            /// the stop.
            struct Replies<T> {
                volumes: TypedTx<Result<RawFd>>,
                ends: TypedTx<Result<T>>,
            }

            /// The work of the volume owner on its own thread: opens a
            /// volume, hands its descriptor back, transacts until the stop
            /// of the volume ends that transact, hands the outcome back and
            /// closes the volume.
            async fn own(args: ThreadArgs<Replies<usize>>) -> Result<()> {
                let Replies { volumes, ends } = args.signal.next().await?;
                let volume = match WinFsp::open(SERIAL).await {
                    Ok(volume) => volume,
                    Err(error) => {
                        let sent = volumes.send(Err(error)).await;
                        return volumes.close().await.and(sent);
                    }
                };
                let sent = volumes.send(Ok(volume.volume())).await;
                let closed = volumes.close().await;
                let mut requests = vec![0; REQUESTS];
                let held = volume.transact(&[], &mut requests).await;
                let ended = ends.send(held).await;
                let shut = ends.close().await;
                let released = volume.close().await;
                sent.and(closed).and(ended).and(shut).and(released)
            }

            /// A transact the driver holds on the thread of the volume
            /// owner, a worker of `PoolBuilder` of wasm-direct-core, ends
            /// with an error once `WinFsp::stop` reaches its volume from
            /// the thread of the controller, and the owner closes the
            /// volume and ends its thread.
            #[test]
            fn stop_of_a_held_transact() {
                let builder = RuntimeBuilder::try_default().unwrap();
                let runtime = builder.build_local().unwrap();
                runtime.block_on(async {
                    let volumes = pipe::pipe2(REPLIES).await.unwrap();
                    let ends = pipe::pipe2(REPLIES).await.unwrap();
                    let pool = PoolBuilder {
                        cpu_affinity: false,
                        max_local_threads: 1,
                        rt: RuntimeBuilder::try_default().unwrap(),
                    };
                    let pool = pool.build(own).await.unwrap();
                    let replies = Replies {
                        volumes: volumes.tx,
                        ends: ends.tx,
                    };
                    pool.send(replies).await.unwrap();
                    let volume = volumes.rx.next().await.unwrap().unwrap();
                    let stopped = WinFsp::stop(volume).await;
                    let held = ends.rx.next().await.unwrap();
                    volumes.rx.close().await.unwrap();
                    ends.rx.close().await.unwrap();
                    drop(pool);
                    stopped.unwrap();
                    assert!(held.is_err());
                })
            }

            /// The pool of one worker thread of a case, each worker on the
            /// default runtime builder.
            fn pool() -> Result<PoolBuilder> {
                let rt = RuntimeBuilder::try_default()?;
                Ok(PoolBuilder {
                    cpu_affinity: false,
                    max_local_threads: 1,
                    rt,
                })
            }

            /// The work of the drive owner on its own thread: opens a volume
            /// with its drive and its link to the mounts at `ADDRESS`, hands
            /// its descriptor back, serves the resource of the case until the
            /// stop of the volume ends the drive, and hands the outcome back.
            async fn volume_owner(
                args: ThreadArgs<(Replies<()>, String)>,
            ) -> Result<()> {
                let (Replies { volumes, ends }, drive) =
                    args.signal.next().await?;
                let opened = async {
                    let mut volume = WinFsp::open(SERIAL).await?;
                    let linked = match volume.mount(&drive) {
                        Ok(()) => Link::open(SocketAddr::from(ADDRESS)).await,
                        Err(error) => Err(error),
                    };
                    match linked {
                        Ok(link) => Ok((volume, link)),
                        Err(error) => volume.close().await.and(Err(error)),
                    }
                };
                let (volume, link) = match opened.await {
                    Ok(opened) => opened,
                    Err(error) => {
                        let sent = volumes.send(Err(error)).await;
                        return volumes.close().await.and(sent);
                    }
                };
                let sent = volumes.send(Ok(volume.volume())).await;
                let closed = volumes.close().await;
                let served = volume.serve(link, RESOURCE).await;
                let ended = ends.send(served).await;
                let shut = ends.close().await;
                sent.and(closed).and(ended).and(shut)
            }

            /// Runs each command against the selected drive through the shell on the
            /// thread of the controller and hands its exit codes back; the
            /// process work of wasm-direct-core then ends a command still
            /// running and releases it.
            async fn commands(drive: &str) -> Result<[i32; OUTPUTS.len()]> {
                use alloc::format;

                let shell = crate::os::windows::system_program("cmd.exe")?;
                let (working, _) =
                    shell.rsplit_once('\\').ok_or(ErrorKind::InvalidFilename)?;
                // Spawn quotes individual arguments, so /c and its command
                // are passed as one argument.
                let commands = [
                    format!(r"/cdir /b {drive}\*"),
                    format!(r"/ctype {drive}\a"),
                    format!(r"/ccopy {drive}\a {drive}\b"),
                    format!(r"/cren {drive}\b c"),
                    format!(r"/cmkdir {drive}\d"),
                    format!(r"/crd {drive}\d"),
                    format!(r"/cdel {drive}\c"),
                    format!(r"/cdir /b {drive}\*"),
                ];
                let mut ended = [0; OUTPUTS.len()];
                for ((code, command), output) in
                    ended.iter_mut().zip(commands).zip(OUTPUTS)
                {
                    let id = builtins::process::spawn(
                        &shell,
                        &[&command],
                        working,
                        output,
                        "",
                    )
                    .await?;
                    let exited = exit_code(id).await;
                    builtins::process::terminate(id).await?;
                    builtins::process::release(id).await?;
                    *code = exited?;
                }
                Ok(ended)
            }

            /// The bytes a command of the drive case printed into `path`,
            /// which then leaves.
            async fn printed(path: &str) -> Result<Vec<u8>> {
                let path = PathBuf::try_from(path)?;
                let options = FileOptions::default().read_only();
                let file = File::open(&path, options).await?;
                let mut bytes = Vec::new();
                let read = file.read_buf(&mut bytes, 0, PRINTED).await;
                file.close().await?;
                builtins::fs::unlink(&path).await?;
                read.map(|_| bytes)
            }

            /// A drive of the case resource over its link to the mounts of
            /// `Mount` on the thread of the controller: the drive owner, a
            /// worker of `PoolBuilder` of wasm-direct-core, serves the volume
            /// on an available drive, `dir` of the shell lists the file of the resource
            /// and `type` prints its bytes, each file work one command of the
            /// link, and the stop of the volume after the commands, on the
            /// thread of the controller, ends the drive, its link and the
            /// mount.
            #[test]
            fn a_drive_over_its_link() {
                let builder = RuntimeBuilder::try_default().unwrap();
                let runtime = builder.build_local().unwrap();
                let on = Mount::switch(Command::new(ID))
                    .try_get_matches_from([ID, "--mount"])
                    .unwrap();
                runtime.block_on(async {
                    let resource = PathBuf::try_from(RESOURCE).unwrap();
                    builtins::fs::mkdir(&resource, DIR_MODE, false)
                        .await
                        .unwrap();
                    let path = PathBuf::try_from(FILE).unwrap();
                    let file = File::create(&path, false).await.unwrap();
                    file.write_to(0, b"pond").await.unwrap();
                    file.close().await.unwrap();
                    let log: TypedPipe2<String> = pipe::pipe2(1).await.unwrap();
                    let mount = Mount::open(&on, log.tx.detach())
                        .await
                        .unwrap()
                        .unwrap();
                    let root: TypedPipe2<Result<()>> =
                        pipe::pipe2(1).await.unwrap();
                    let router = StaticHttpRouter::<&str>::default();
                    let address = SocketAddr::from(ADDRESS);
                    let mut server =
                        HttpServer::bind_with_router(address, 8, router)
                            .await
                            .unwrap();
                    let route = HttpRoutePattern::from_static(ROUTE);
                    let queue = mount.queue.tx.detach();
                    server.register(ROUTE, route, move || {
                        Some(move |handle| {
                            Mount::serve(handle, queue, Mount::answer)
                        })
                    });
                    let stop = mount.stop();
                    let owner =
                        mount.run(root.tx.detach(), Some(async || Ok(())));
                    let server = async move {
                        let fd = server.accept().await?.unwrap();
                        server.handle_raw_once(fd.as_raw_fd()).await;
                        fd.close().await?;
                        server.close().await
                    };
                    let used = async {
                        let drive = Mount::letter(&[]).await?;
                        let volumes = pipe::pipe2(REPLIES).await?;
                        let ends = pipe::pipe2(REPLIES).await?;
                        let drives = pool()?.build(volume_owner).await?;
                        let replies = Replies {
                            volumes: volumes.tx,
                            ends: ends.tx,
                        };
                        drives.send((replies, drive.clone())).await?;
                        let volume = volumes.rx.next().await??;
                        let ended = commands(&drive).await;
                        let stopped = WinFsp::stop(volume).await;
                        let served = ends.rx.next().await?;
                        volumes.rx.close().await?;
                        ends.rx.close().await?;
                        drop(drives);
                        stop.await?;
                        Ok::<_, Error>((stopped.and(ended), served))
                    };
                    let (server, used, owner) =
                        join3(server, used, owner).await;
                    let mut outputs = Vec::new();
                    for output in OUTPUTS {
                        outputs.push(printed(output).await);
                    }
                    builtins::fs::unlink(&path).await.unwrap();
                    builtins::fs::rmdir(&resource).await.unwrap();
                    server.unwrap();
                    owner.unwrap();
                    let (ended, served) = used.unwrap();
                    served.unwrap();
                    assert_eq!(ended.unwrap(), [0; OUTPUTS.len()]);
                    let mut outputs = outputs.into_iter();
                    let mut next = || outputs.next().unwrap().unwrap();
                    assert_eq!(next(), b"a\r\n");
                    assert_eq!(next(), b"pond");
                    assert!(!next().is_empty());
                    for _ in 0..4 {
                        assert_eq!(next(), b"");
                    }
                    assert_eq!(next(), b"a\r\n");
                    root.rx.close().await.unwrap();
                    root.tx.close().await.unwrap();
                })
            }
        }
        _ => {}
    }
}
