//! The mount subsystem of the controller.

mod consts;

use alloc::{collections::BTreeMap, string::String, vec::Vec};
use core::pin::{Pin, pin};

use wasm_direct_console::mount::Mount as Drive;
use wasm_direct_core::{
    builtins::pipe,
    clap::{Arg, ArgAction, ArgMatches, Command},
    fd::{AsRawFd, RawFd},
    futures::{
        FutureExt, StreamExt,
        future::{Either, FusedFuture, select},
    },
    path::PathBuf,
    pipe::{Pipe2, TypedPipe2, TypedTx},
    result::Result,
    serde::BytesSerialize,
};
use wasm_direct_fs_websocket::controller::Controller;
use wasm_direct_http::{HttpHandle, HttpMethod, HttpResponse, WebSocketFrame};

use crate::http::Http;

use self::consts::{
    ANSWER, BINARY, CLOSE, CONTENT_TYPE, DRIVES, ENV, ID, JSON, QUEUE, ROUTE,
    STOP,
};

/// The drive the mount owner runs: a mounted `Fuse` on Linux, and on
/// Windows the ask of a `WinFsp` drive, which the owner opens on a worker
/// of its own.
#[cfg(any(target_os = "linux", windows))]
type Driver = cfg_select! {
    target_os = "linux" => wasm_direct_fs_driver::fuse::Fuse,
    _ => Asked,
};

/// One order to the mount owner.
enum Order {
    /// A mount opens: the descriptor of its stop receiver names it, the
    /// owner takes the sending end of its stop pipe, and a drive of the
    /// machine names its console `Mount` and the root of its volume.
    Open(RawFd, TypedTx<Result<()>>, Option<(Drive, String)>),
    /// The mount the descriptor names ends.
    Shut(RawFd),
    /// A new drive, its target and the receiving end of its stop pipe,
    /// whose `Open` came ahead of its mount; the owner runs it as a work of
    /// its own, so the drive outlives the connection that asked it.
    #[cfg(any(target_os = "linux", windows))]
    Drive(Driver, String, wasm_direct_core::pipe::TypedRx<Result<()>>),
    /// The console `Mount` and the root of the volume of every live drive,
    /// answered on the pipe.
    List(TypedTx<Vec<(Drive, String)>, RawFd>),
    /// The stop comes next: the owner takes the sending end of the pipe of
    /// that stop and closes it once every drive has ended, ahead of the end
    /// of the mounts.
    End(TypedTx<Option<()>>),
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
/// its completion leaving as one binary message. A message out of form ends
/// the connection. `POST /v1/mounts?resource=<UUID>` mounts that resource of
/// the machine as a drive under `/run/user/<uid>/<UUID>`, or `/run/<UUID>`
/// for the superuser, linked to `GET /v1/mount` of this controller, and
/// `GET /v1/mounts` answers the console `Mount` of every live drive, and
/// `reach` walks each path of the file works of the controller and of the
/// commands of each mount past its own drives, to the root of the volume of
/// each. Each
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
}

impl Mount {
    /// Adds the switch `--mount` of the subsystem, also taken from its
    /// environment value `WASM_DIRECT_CONTROLLER_MOUNT`, to the Clap command.
    pub fn switch(command: Command) -> Command {
        let switch = Arg::new(ID).long(ID).env(ENV).action(ArgAction::SetTrue);
        command.arg(switch)
    }

    /// Opens the pipe of the owner when the switch stands in `switches`.
    pub async fn open(switches: &ArgMatches) -> Result<Option<Self>> {
        if !switches.get_flag(ID) {
            return Ok(None);
        }
        let queue = pipe::pipe2(QUEUE).await?;
        Ok(Some(Self { queue }))
    }

    /// Registers the mounts at `GET /v1/mount` and the drives at
    /// `/v1/mounts` of the local HTTP owner, each holding a detached sending
    /// end of the pipe of the owner.
    pub fn register(&self, http: &mut Http) {
        let queue = self.queue.tx.detach();
        http.register(ROUTE, move || {
            Some(move |handle| Self::serve(handle, queue))
        });
        let queue = self.queue.tx.detach();
        http.register(DRIVES, move || {
            Some(move |handle| Self::drives(handle, queue))
        })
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

    /// Holds the mounts until the stop and the end of the last mount, then
    /// closes the pipe inside the work of the owner; a fault hands its
    /// outcome to the root owner through `root`, and the owner then waits for
    /// its stop, so the stop lands on an open pipe.
    pub async fn run(self, root: TypedTx<Result<()>, RawFd>) -> Result<()> {
        let outcome = self.hold().await;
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
    /// the stop came.
    async fn hold(&self) -> Result<()> {
        let mut mounts = BTreeMap::new();
        let mut end = None;
        while let Some(order) = self.queue.rx.next().await? {
            match order {
                Order::Open(id, stop, drive) => {
                    mounts.insert(id, (stop, drive));
                }
                Order::Shut(id) => {
                    if let Some((stop, _)) = mounts.remove(&id) {
                        stop.close().await?;
                    }
                }
                #[cfg(any(target_os = "linux", windows))]
                Order::Drive(fuse, target, rx) => self.spawn(fuse, target, rx),
                Order::List(answer) => {
                    let drives =
                        mounts.values().filter_map(|(_, drive)| drive.clone());
                    answer.send(drives.collect()).await?;
                }
                Order::End(ended) => end = Some(ended),
            }
        }
        let (drives, mounts): (Vec<_>, Vec<_>) = mounts
            .into_iter()
            .partition(|(_, (_, drive))| drive.is_some());
        let drives = drives.into_iter().map(|(_, (stop, _))| stop).collect();
        let mut mounts = mounts
            .into_iter()
            .map(|(id, (stop, _))| (id, stop))
            .collect();
        self.end(drives, Some(&mut mounts)).await?;
        if let Some(end) = end {
            end.close().await?;
        }
        self.end(mounts.into_values().collect(), None).await
    }

    /// Closes each of `stops` and serves the orders until each of them, and
    /// each one that opens meanwhile, has sent its end, closing the stop of
    /// each such one at its opening; while `mounts` stands, a mount that
    /// opens joins it and the stop of each of its mounts that ends of its
    /// own closes. Each listing answers none.
    async fn end(
        &self,
        stops: Vec<TypedTx<Result<()>>>,
        mut mounts: Option<&mut BTreeMap<RawFd, TypedTx<Result<()>>>>,
    ) -> Result<()> {
        let mut live = stops.len();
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
                Some(Order::Shut(id)) => {
                    match mounts.as_mut().and_then(|mounts| mounts.remove(&id))
                    {
                        Some(stop) => stop.close().await?,
                        None => live -= 1,
                    }
                }
                #[cfg(any(target_os = "linux", windows))]
                Some(Order::Drive(fuse, target, rx)) => {
                    self.spawn(fuse, target, rx)
                }
                Some(Order::List(answer)) => answer.send(Vec::new()).await?,
                Some(Order::End(ended)) => ended.close().await?,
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
    async fn serve(
        handle: HttpHandle,
        queue: TypedTx<Option<Order>, RawFd>,
    ) -> Result<HttpResponse> {
        let Pipe2 { rx, tx } = pipe::pipe2(STOP).await?;
        let id = rx.as_raw_fd();
        queue.send(Some(Order::Open(id, tx, None))).await?;
        let (served, shut) = {
            let mut stopped = pin!(rx.next().fuse());
            let served = Self::mount(handle, stopped.as_mut(), &queue).await;
            let shut = queue.send(Some(Order::Shut(id))).await;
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
    /// closes; one completion buffer serves every command, the one read
    /// waits beside every frame, and each command goes to `Controller` with
    /// the reach of the owner on `queue`.
    async fn mount<S>(
        handle: HttpHandle,
        mut stopped: Pin<&mut S>,
        queue: &TypedTx<Option<Order>, RawFd>,
    ) -> Result<HttpResponse>
    where
        S: Future,
    {
        let mut socket = handle.upgrade_ws().await?;
        {
            let (frames, sender) = socket.split();
            let mut frames = pin!(frames);
            let mut completion = Vec::new();
            loop {
                match select(frames.next(), stopped.as_mut()).await {
                    Either::Left((Some(frame), _)) => {
                        completion.clear();
                        let bytes = frame.bytes();
                        Self::answer(&bytes, &mut completion, queue).await?;
                        let answer = WebSocketFrame::new(BINARY, &completion);
                        sender.send(answer).await?;
                    }
                    Either::Left((None, _)) => break,
                    Either::Right((_, next)) => {
                        let closing = WebSocketFrame::new(CLOSE, &[]);
                        let closing = sender.send(closing).await;
                        next.await;
                        closing?;
                        break;
                    }
                }
            }
        }
        socket.close().await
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
                _ => {
                    let drives = Self::list(&queue).await?.into_iter();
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

    /// Hands the owner on `queue` a listing and waits on the eDMA recv of a
    /// pipe of its own for the console `Mount` and the root of the volume of
    /// every live drive.
    async fn list(
        queue: &TypedTx<Option<Order>, RawFd>,
    ) -> Result<Vec<(Drive, String)>> {
        let pipe = pipe::pipe2(ANSWER).await?;
        let answer = pipe.tx.detach();
        let outcome = async {
            queue.send(Some(Order::List(answer))).await?;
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
        use alloc::format;

        use serde::Deserialize;
        use wasm_direct_capacity::volume::Volume;
        use wasm_direct_console::mount_state::MountState;
        use wasm_direct_core::{
            builtins,
            error::{ErrorKind, bail},
            fs::{DIR_MODE, File, FileOptions},
            pipe::TypedRx,
            runtime,
        };
        use wasm_direct_fs_driver::{fuse::Fuse, link::Link};

        use self::consts::{
            CURRENT, DASH, DASHES, GID, LINKS, LOCAL, PAGE, PARENT, ROOT, RUN,
            SLASH, STATUS, UID, USERS,
        };

        /// The query of a drive: the UUID of the resource it mounts.
        #[derive(Deserialize)]
        struct Query {
            resource: String,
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
            /// owner on `queue`; a resource that stands mounted answers its
            /// live drive, and a volume of another UUID answers `NotFound`.
            async fn start(
                handle: &HttpHandle,
                queue: &TypedTx<Option<Order>, RawFd>,
            ) -> Result<Drive> {
                let Query { resource } = handle.query()?;
                let drives = Self::list(queue).await?;
                if let Some((drive, _)) = drives
                    .into_iter()
                    .find(|(drive, _)| drive.resource == resource)
                {
                    return Ok(drive);
                }
                let volumes = Volume::list().await?;
                let Some(volume) = volumes
                    .iter()
                    .find(|volume| Self::uuid(volume.id()) == resource)
                else {
                    bail!(NotFound, "resource {resource}");
                };
                let root =
                    format!("{}/", volume.mount_point().trim_end_matches('/'));
                let (target, owner) = Self::target(&resource).await?;
                let drive = Drive {
                    id: resource.clone(),
                    path: String::new(),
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
                    let link = Link::open(LOCAL).await;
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
                    Ok(fuse) => Order::Drive(fuse, drive.target.clone(), rx),
                    Err(error) => {
                        let shut = queue.send(Some(Order::Shut(id))).await;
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

            /// Runs `fuse`, the drive at `target`, beside the read of `rx`,
            /// the receiving end of its stop pipe, in a work of the owner of
            /// its own; its end goes to tracing.
            fn spawn(
                &self,
                fuse: Fuse,
                target: String,
                rx: TypedRx<Result<()>>,
            ) {
                let queue = self.queue.tx.detach();
                runtime::spawn_local(async move {
                    let driven = Self::drive(fuse, target, rx, queue).await;
                    if let Err(error) = driven {
                        ::wasm_direct_core::tracing::warn!(
                            "failed to end a drive: {error}"
                        );
                    }
                });
            }

            // 교시: "모든 wasm-direct-fs 는 콘솔에서든 탐색기에서든
            // 명령어로든 언마운트가능한 상태로 하라." and "제거 과정엔 종료
            // 과정이 당연히 포함된다."
            /// Runs `fuse`, the drive at `point`, beside one read of `rx`,
            /// its stop pipe, whose sending end the owner on `queue` holds
            /// from before the mount: the stop unmounts the drive, so its
            /// read of /dev/fuse ends, and an unmount of the user ends it
            /// the same way; then its directory leaves, its end reaches the
            /// owner, and the read of the stop pipe runs to its end before
            /// the receiver closes.
            async fn drive(
                fuse: Fuse,
                point: String,
                rx: TypedRx<Result<()>>,
                queue: TypedTx<Option<Order>, RawFd>,
            ) -> Result<()> {
                let target = PathBuf::try_from(point.as_str())?;
                let id = rx.as_raw_fd();
                let (served, shut) =
                    {
                        let mut stopped = pin!(rx.next().fuse());
                        let mut serving = pin!(fuse.serve().fuse());
                        let served =
                            match select(serving.as_mut(), stopped.as_mut())
                                .await
                            {
                                Either::Left((served, _)) => served,
                                Either::Right((_, serving)) => {
                                    let unmounted = Fuse::unmount(&point);
                                    unmounted.and(serving.await)
                                }
                            };
                        let removed = builtins::fs::rmdir(&target).await;
                        let shut = queue.send(Some(Order::Shut(id))).await;
                        if !stopped.is_terminated() {
                            let _ = stopped.await; // the stop itself: a closed end
                        }
                        (served.and(removed), shut)
                    };
                let closed = rx.close().await;
                shut.and(closed).and(served)
            }

            /// The directory of the drive of `resource` and its owner, the
            /// real user and group of the process: `/run/<UUID>` for the
            /// superuser and `/run/user/<uid>/<UUID>` for every other user,
            /// the identities read from the `Uid:` and `Gid:` lines of
            /// `/proc/self/status` through one eDMA read.
            async fn target(resource: &str) -> Result<(String, [u32; 2])> {
                let options = FileOptions::default().read_only();
                let file =
                    File::open(&PathBuf::try_new(STATUS)?, options).await?;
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
                let target = match user {
                    ROOT => format!("{RUN}/{resource}"),
                    user => format!("{USERS}/{user}/{resource}"),
                };
                Ok((target, [user, group]))
            }

            /// The UUID form of the 128 bits `id`, `8-4-4-4-12` lowercase
            /// hexadecimal digits (RFC 9562 clause 4).
            fn uuid(id: u128) -> String {
                let mut uuid = format!("{id:032x}");
                for dash in DASHES.into_iter().rev() {
                    uuid.insert(dash, DASH);
                }
                uuid
            }

            // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각
            // 반응하고" and "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
            // wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이
            // 해당 작업담당자 task 를 전용으로 만들어 작업을 비동기
            // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
            // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각
            // 반응하고"
            /// Answers the command of `message` into `completion` through
            /// `Controller`, each path of its work placed beside the live
            /// drives the owner on `queue` answers once for the command, so
            /// no work of a drive waits on a drive its own runtime serves,
            /// a listing of the directory that holds its own target among
            /// them, and every link of the path reaches the link-free walk
            /// of `Controller` as a name.
            async fn answer(
                message: &[u8],
                completion: &mut Vec<u8>,
                queue: &TypedTx<Option<Order>, RawFd>,
            ) -> Result<()> {
                let drives = Self::list(queue).await?;
                let reach = async |path| Self::place(path, &drives);
                Controller::answer(message, completion, &reach).await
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
                    placed = format!("{placed}{SLASH}{name}");
                    let drive =
                        drives.iter().find(|(drive, _)| drive.target == placed);
                    if let Some((_, root)) = drive {
                        placed = String::from(root.trim_end_matches(SLASH));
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
                let mut names: Vec<_> =
                    path.rsplit(SLASH).map(String::from).collect();
                let mut walked = String::new();
                let mut links = 0;
                let mut crossed = false;
                while let Some(name) = names.pop() {
                    if name.is_empty() || name == CURRENT {
                        continue;
                    }
                    if name == PARENT {
                        walked.truncate(walked.rfind(SLASH).unwrap_or(0));
                        continue;
                    }
                    let next = format!("{walked}{SLASH}{name}");
                    let drive =
                        drives.iter().find(|(drive, _)| drive.target == next);
                    if let Some((_, root)) = drive {
                        walked = String::from(root.trim_end_matches(SLASH));
                        crossed = true;
                        continue;
                    }
                    let link = PathBuf::try_from(next.as_str())?;
                    match builtins::fs::read_link(&link).await {
                        Ok(link) if links < LINKS => {
                            links += 1;
                            if link.starts_with(SLASH) {
                                walked.clear();
                            }
                            names.extend(link.rsplit(SLASH).map(String::from));
                        }
                        Err(error)
                            if *error.kind() == ErrorKind::InvalidInput =>
                        {
                            walked = next;
                        }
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
        use alloc::format;

        use serde::Deserialize;
        use wasm_direct_capacity::volume::Volume;
        use wasm_direct_console::mount_state::MountState;
        use wasm_direct_core::{
            RuntimeBuilder, builtins,
            default::TryDefault,
            error::{Error, ErrorKind, bail},
            pipe::TypedRx,
            runtime,
            thread::pool::{PoolBuilder, ThreadArgs, ThreadPool},
        };
        use wasm_direct_fs_driver::{link::Link, winfsp::WinFsp};

        use self::consts::{
            BACKSLASH, COLON, DASH, DASHES, LETTERS, LOCAL, REPLIES,
            SEPARATORS, THREADS,
        };

        /// The query of a drive: the UUID of the resource it mounts.
        #[derive(Deserialize)]
        struct Query {
            resource: String,
        }

        /// The ask of a `WinFsp` drive to the mount owner: the serial of its
        /// volume, the root of its volume of the machine, and the sending
        /// end of the pipe that answers the asker once the drive stands.
        struct Asked {
            serial: u32,
            root: String,
            mounted: TypedTx<Result<()>, RawFd>,
        }

        /// What the volume owner of a drive takes on its worker: the serial
        /// and the drive letter of its volume, the root it serves, and the
        /// reply pipes of the descriptor of its volume and of the outcome of
        /// its serve.
        struct Owned {
            serial: u32,
            letter: String,
            root: String,
            volumes: TypedTx<Result<RawFd>>,
            ends: TypedTx<Result<()>>,
        }

        impl Mount {
            // 교시: "Windows 에서는 D: 와 같이 드라이브로" and "이 UUID 는
            // 마운트 시의 디렉토리명 등 충돌이 발생하지 않아야 하는 모든 곳에
            // 사용하되, 별칭이나 human-readable UI/UX 등 표현법과는
            // 구분하라." and "마운트 시 드라이브 심볼 "D:" 등은 내 입장에서
            // 편리하게 사용할 수 있는 형태를 의미한다."
            /// Mounts the volume of the machine whose UUID the query of
            /// `handle` names as a drive letter of the logon session of the
            /// controller, through a `WinFsp` drive linked to
            /// `GET /v1/mount` of this controller, whose work the owner on
            /// `queue` runs, and answers once the drive stands; a resource
            /// that stands mounted answers its live drive, and a volume of
            /// another UUID answers `NotFound`.
            async fn start(
                handle: &HttpHandle,
                queue: &TypedTx<Option<Order>, RawFd>,
            ) -> Result<Drive> {
                let Query { resource } = handle.query()?;
                let drives = Self::list(queue).await?;
                if let Some((drive, _)) =
                    drives.iter().find(|(drive, _)| drive.resource == resource)
                {
                    return Ok(drive.clone());
                }
                let volumes = Volume::list().await?;
                let Some(volume) = volumes
                    .iter()
                    .find(|volume| Self::uuid(volume.id()) == resource)
                else {
                    bail!(NotFound, "resource {resource}");
                };
                let root = volume.mount_point().trim_end_matches(SEPARATORS);
                let root = String::from(root);
                let bytes = volume.id().to_le_bytes();
                let serial = bytes.first_chunk().copied().unwrap_or_default();
                let serial = u32::from_le_bytes(serial);
                let target = Self::letter(&drives).await?;
                let drive = Drive {
                    id: resource.clone(),
                    path: String::new(),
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

            /// Runs the drive `asked` at the letter `letter` beside the read
            /// of `rx`, the receiving end of its stop pipe, in a work of the
            /// owner of its own; its end goes to tracing.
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
                        ::wasm_direct_core::tracing::warn!(
                            "failed to end a drive: {error}"
                        );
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
            /// the volume through `WinFsp::stop` from this thread, so the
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
                    serial,
                    root,
                    mounted,
                } = asked;
                let id = rx.as_raw_fd();
                let volumes = pipe::pipe2(REPLIES).await?;
                let ends = pipe::pipe2(REPLIES).await?;
                let owned = Owned {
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
                        let shut = queue.send(Some(Order::Shut(id))).await;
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
                                    let halted = WinFsp::stop(volume).await;
                                    halted.and(serving.await)
                                }
                            };
                        drop(pool);
                        let shut = queue.send(Some(Order::Shut(id))).await;
                        if !stopped.is_terminated() {
                            let _ = stopped.await; // the stop itself: a closed end
                        }
                        (served, shut)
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
                    serial,
                    letter,
                    root,
                    volumes,
                    ends,
                } = args.signal.next().await?;
                let opened = async {
                    let mut volume = WinFsp::open(serial).await?;
                    let linked = match volume.mount(&letter) {
                        Ok(()) => Link::open(LOCAL).await,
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
                        let closed = volumes.close().await;
                        return closed.and(ends.close().await).and(sent);
                    }
                };
                let sent = volumes.send(Ok(volume.volume())).await;
                let closed = volumes.close().await;
                let served = volume.serve(link, &root).await;
                let ended = ends.send(served).await;
                let shut = ends.close().await;
                sent.and(closed).and(ended).and(shut)
            }

            /// The highest drive letter from `Z:` down to `D:` that no live
            /// drive of `drives` holds and whose root answers `NotFound` to
            /// the eDMA `statx` of wasm-direct-core, the way `net use *` of
            /// Windows takes a letter; the letters of the live drives stay
            /// unread, since this thread serves them.
            async fn letter(drives: &[(Drive, String)]) -> Result<String> {
                for letter in LETTERS.rev() {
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

            /// The UUID form of the 128 bits `id`, `8-4-4-4-12` lowercase
            /// hexadecimal digits (RFC 9562 clause 4).
            fn uuid(id: u128) -> String {
                let mut uuid = format!("{id:032x}");
                for dash in DASHES.into_iter().rev() {
                    uuid.insert(dash, DASH);
                }
                uuid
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

            // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각
            // 반응하고"
            /// Answers the command of `message` into `completion` through
            /// `Controller`, each path of its work placed beside the live
            /// drives the owner on `queue` answers once for the command, so
            /// no work of a drive waits on a drive its own runtime serves.
            async fn answer(
                message: &[u8],
                completion: &mut Vec<u8>,
                queue: &TypedTx<Option<Order>, RawFd>,
            ) -> Result<()> {
                let drives = Self::list(queue).await?;
                let reach = async |path| Self::place(path, &drives);
                Controller::answer(message, completion, &reach).await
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

            /// Answers the command of `message` into `completion` through
            /// `Controller`; the drives of this platform stand in the work
            /// of the mount cell, so every path goes as it stands.
            async fn answer(
                message: &[u8],
                completion: &mut Vec<u8>,
                _: &TypedTx<Option<Order>, RawFd>,
            ) -> Result<()> {
                let same =
                    async |path: PathBuf| -> Result<PathBuf> { Ok(path) };
                Controller::answer(message, completion, &same).await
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
    use alloc::{vec, vec::Vec};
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
            assert!(Mount::open(&off).await.unwrap().is_none());
            let mount = Mount::open(&on).await.unwrap().unwrap();
            let root: TypedPipe2<Result<()>> = pipe::pipe2(1).await.unwrap();
            let router = StaticHttpRouter::<&str>::default();
            let mut server = HttpServer::bind_with_router(address, 8, router)
                .await
                .unwrap();
            let route = HttpRoutePattern::from_static(ROUTE);
            let queue = mount.queue.tx.detach();
            server.register(ROUTE, route, move || {
                Some(move |handle| Mount::serve(handle, queue))
            });
            let stop = mount.stop();
            let owner = mount.run(root.tx.detach());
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
            let mount = Mount::open(&on).await.unwrap().unwrap();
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
            let owner = mount.run(root.tx.detach());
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
        target_os = "linux" => {
            use alloc::{format, string::String};

            use wasm_direct_console::{
                mount::Mount as Drive, mount_state::MountState,
            };
            use wasm_direct_core::{fs::DIR_MODE, path::PathBuf};

            use super::consts::SLASH;

            /// A live drive at `target` over the volume at `root`.
            fn live(target: &str, root: &str) -> (Drive, String) {
                let drive = Drive {
                    id: String::new(),
                    path: String::new(),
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

            /// The drive of the drive case.
            const DRIVE: &str = "P:";

            /// The shell that runs the commands of the drive case.
            const SHELL: &str = r"C:\Windows\System32\cmd.exe";

            /// The working directory of the shell.
            const WORKING: &str = r"C:\";

            /// The commands of the drive case on the drive, each with the
            /// file its output goes to: the shell reads its own command line
            /// and the spawn of wasm-direct-core quotes each argument, so
            /// `/c` and its command stand in one argument. The drive lists
            /// and prints the file, copies it, renames the copy, makes and
            /// removes a directory, deletes the copy and lists the file
            /// alone again.
            const COMMANDS: [(&str, &str); 8] = [
                (r"/cdir /b P:\*", ".winfsp-case-dir"),
                (r"/ctype P:\a", ".winfsp-case-type"),
                (r"/ccopy P:\a P:\b", ".winfsp-case-copy"),
                (r"/cren P:\b c", ".winfsp-case-ren"),
                (r"/cmkdir P:\d", ".winfsp-case-mkdir"),
                (r"/crd P:\d", ".winfsp-case-rd"),
                (r"/cdel P:\c", ".winfsp-case-del"),
                (r"/cdir /b P:\*", ".winfsp-case-last"),
            ];

            /// The milliseconds the drive case waits for each command.
            const WAIT: u32 = 30_000;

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

            /// The pipe the user of the drive case takes beside the volume
            /// it stops: the exit codes of its commands.
            struct Users {
                volume: RawFd,
                codes: TypedTx<Result<[i32; COMMANDS.len()]>>,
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
            async fn volume_owner(args: ThreadArgs<Replies<()>>) -> Result<()> {
                let Replies { volumes, ends } = args.signal.next().await?;
                let opened = async {
                    let mut volume = WinFsp::open(SERIAL).await?;
                    let linked = match volume.mount(DRIVE) {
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

            /// The user of the drive case on a thread of its own, since the
            /// wait of a process holds its thread: runs each command of
            /// `COMMANDS` through the shell and waits for its end, then
            /// stops the volume it takes and hands the exit codes back.
            async fn user(args: ThreadArgs<Users>) -> Result<()> {
                let Users { volume, codes } = args.signal.next().await?;
                let used = async {
                    let mut ended = [0; COMMANDS.len()];
                    for (code, (command, output)) in
                        ended.iter_mut().zip(COMMANDS)
                    {
                        let id = builtins::process::spawn(
                            SHELL,
                            &[command],
                            WORKING,
                            output,
                            "",
                        )
                        .await?;
                        let waited = builtins::process::wait(id, WAIT).await;
                        builtins::process::release(id).await?;
                        *code = waited?;
                    }
                    Ok(ended)
                };
                let used = used.await;
                let stopped = WinFsp::stop(volume).await;
                let sent = codes.send(stopped.and(used)).await;
                codes.close().await.and(sent)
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
            /// of `P:`, `dir` of the shell lists the file of the resource
            /// and `type` prints its bytes, each file work one command of the
            /// link, and the stop of the volume from the thread of the user
            /// ends the drive, its link and the mount.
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
                    let mount = Mount::open(&on).await.unwrap().unwrap();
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
                        Some(move |handle| Mount::serve(handle, queue))
                    });
                    let stop = mount.stop();
                    let owner = mount.run(root.tx.detach());
                    let server = async move {
                        let fd = server.accept().await?.unwrap();
                        server.handle_raw_once(fd.as_raw_fd()).await;
                        fd.close().await?;
                        server.close().await
                    };
                    let used = async {
                        let volumes = pipe::pipe2(REPLIES).await?;
                        let ends = pipe::pipe2(REPLIES).await?;
                        let codes = pipe::pipe2(REPLIES).await?;
                        let drives = pool()?.build(volume_owner).await?;
                        let replies = Replies {
                            volumes: volumes.tx,
                            ends: ends.tx,
                        };
                        drives.send(replies).await?;
                        let volume = volumes.rx.next().await??;
                        let users = pool()?.build(user).await?;
                        let asked = Users {
                            volume,
                            codes: codes.tx,
                        };
                        users.send(asked).await?;
                        let ended = codes.rx.next().await?;
                        let served = ends.rx.next().await?;
                        volumes.rx.close().await?;
                        ends.rx.close().await?;
                        codes.rx.close().await?;
                        drop(users);
                        drop(drives);
                        stop.await?;
                        Ok::<_, Error>((ended, served))
                    };
                    let (server, used, owner) =
                        join3(server, used, owner).await;
                    let mut outputs = Vec::new();
                    for (_, output) in COMMANDS {
                        outputs.push(printed(output).await);
                    }
                    builtins::fs::unlink(&path).await.unwrap();
                    builtins::fs::rmdir(&resource).await.unwrap();
                    server.unwrap();
                    owner.unwrap();
                    let (ended, served) = used.unwrap();
                    served.unwrap();
                    assert_eq!(ended.unwrap(), [0; COMMANDS.len()]);
                    let mut outputs = outputs.into_iter();
                    let mut next = || outputs.next().unwrap().unwrap();
                    assert_eq!(next(), b"a\r\n");
                    assert_eq!(next(), b"pond");
                    assert!(next().ends_with(b"1 file(s) copied.\r\n"));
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
