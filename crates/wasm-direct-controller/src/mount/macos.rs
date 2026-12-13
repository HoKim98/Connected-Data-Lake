//! macOS drives backed by a macFUSE FSKit channel.

use alloc::{format, rc::Rc, string::String, vec::Vec};
use core::{
    ffi::CStr,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    pin::pin,
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};

use serde::Deserialize;
use wasm_direct_capacity::volume::Volume;
use wasm_direct_console::mount_state::MountState;
use wasm_direct_core::{
    RuntimeBuilder,
    builtins::{self, pipe, process, socket, time},
    clap::{Arg, ArgMatches, Command},
    default::TryDefault,
    error::{Error, ErrorKind, bail},
    fd::{AsRawFd, RawFd},
    future::spawn_local,
    futures::{
        FutureExt,
        future::{Either, FusedFuture, select},
    },
    path::PathBuf,
    pipe::{Pipe2, TypedRx, TypedTx},
    result::Result,
    thread::pool::{PoolBuilder, ThreadArgs},
};
use wasm_direct_fs_driver::{fuse::Fuse, link::Link};
use wasm_direct_fs_websocket::controller::Controller;
use wasm_direct_http::{HttpHandle, HttpResponse};

use crate::os::macos::{
    _NSGetExecutablePath, LocalDirectory, canonical_directory, chmod, chown,
    console_user, geteuid, getpeereid, local_directory, temporary_directory,
};

use super::{
    Drive, Mount, Order,
    consts::{ANSWER, STOP},
};

const LOCAL: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 17832));
const POINT_PREFIX: &str = "data-pond-";
const DIRECTORY_MODE: u32 = 0o700;
const PARENT_MODE: u32 = 0o711;
const WORKER: &str = "macos-mount-worker";
const WORKER_FLAG: &str = "--macos-mount-worker";
const START_CHECKS: usize = 250;
const START_INTERVAL: Duration = Duration::from_millis(100);
const STOP_TIMEOUT_MS: u32 = 5_000;
const WAIT_INTERVAL: Duration = Duration::from_secs(1);
const RUNNING: i32 = -1;

static MOUNT_SEQUENCE: AtomicU32 = AtomicU32::new(0);

fn mount_directory(privileged: bool) -> Result<PathBuf> {
    if privileged {
        // This directory is traversable by the console account running the
        // FSKit worker and is writable by the system controller.
        return local_directory(LocalDirectory::Caches);
    }
    let directory = temporary_directory().ok_or(ErrorKind::NotFound)?;
    PathBuf::try_from(directory.as_str())
}

fn mount_tail<'a>(path: &'a str, target: &str) -> Option<&'a str> {
    let tail = |path: &'a str, target: &str| {
        path.strip_prefix(target)
            .filter(|tail| tail.is_empty() || tail.starts_with('/'))
    };
    if let Some(relative) = tail(path, target) {
        return Some(relative);
    }

    let (target_base, target_point) = target
        .rmatch_indices('/')
        .map(|(start, _)| target.split_at(start))
        .find(|(_, point)| point[1..].starts_with(POINT_PREFIX))?;
    let directory = |base: &str| {
        canonical_directory(if base.is_empty() { "/" } else { base })
    };
    let canonical_target = directory(target_base)?;
    path.rmatch_indices('/').find_map(|(start, _)| {
        let (base, point) = path.split_at(start);
        let relative = tail(point, target_point)?;
        let canonical_base = directory(base)?;
        (canonical_base == canonical_target).then_some(relative)
    })
}

#[derive(Deserialize)]
struct Query {
    resource: String,
    peer: Option<String>,
    root: Option<String>,
}

pub(super) struct DriveRequest {
    root: String,
    address: SocketAddr,
    ready: TypedTx<Result<()>, RawFd>,
    parent: Option<PathBuf>,
}

struct Worker {
    request: DriveRequest,
    point: String,
    end: TypedTx<Result<()>>,
}

struct Detach {
    point: String,
    end: TypedTx<Result<()>>,
}

impl Mount {
    pub(super) fn mount_worker_switch(command: Command) -> Command {
        command.arg(
            Arg::new(WORKER)
                .long(WORKER)
                .num_args(4)
                .hide(true),
        )
    }

    /// Runs only the FSKit drive in the console user's process.
    pub(crate) async fn mount_worker(
        switches: &ArgMatches,
    ) -> Option<Result<()>> {
        let arguments = switches.get_many::<String>(WORKER)?;
        let arguments: Vec<_> = arguments.map(String::as_str).collect();
        Some(Self::serve_mount_worker(&arguments).await)
    }

    async fn serve_mount_worker(arguments: &[&str]) -> Result<()> {
        let [root, address, point, ready] = *arguments else {
            return Err(ErrorKind::InvalidInput.into());
        };
        // SAFETY: the process credential call takes no pointers.
        if unsafe { geteuid() } == 0 {
            return Err(ErrorKind::PermissionDenied.into());
        }
        let address = address.parse().map_err(|_| ErrorKind::InvalidInput)?;
        let ready = PathBuf::try_from(ready)?;
        let link = Link::open(address).await?;
        Fuse::serve_macos(link, root, point, async |status| {
            status?;
            socket::connect_unix(&ready).await?.close().await
        })
        .await
    }

    pub(super) async fn start(
        handle: &HttpHandle,
        queue: &TypedTx<Option<Order>, RawFd>,
    ) -> Result<Drive> {
        let Query {
            resource,
            peer,
            root,
        } = handle.query()?;
        if resource.is_empty()
            || !resource
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
        {
            bail!(InvalidInput, "invalid mount resource identifier");
        }
        if let Some((drive, _)) = Self::list(queue)
            .await?
            .into_iter()
            .find(|(drive, _)| drive.resource == resource)
        {
            if drive.state != MountState::MOUNTED {
                return Err(ErrorKind::ResourceBusy.into());
            }
            return Ok(drive);
        }
        let (root, address) = match peer.as_deref() {
            None => {
                let volumes = Volume::list().await?;
                let volume = volumes
                    .iter()
                    .find(|volume| volume.uuid() == resource)
                    .ok_or(ErrorKind::NotFound)?;
                (String::from(volume.mount_point()), LOCAL)
            }
            Some(peer) => {
                #[cfg(feature = "vpn")]
                {
                    let root = root.ok_or(ErrorKind::NotFound)?;
                    let address = crate::vpn::Vpn::peer(peer)
                        .ok_or(ErrorKind::NotFound)?;
                    (root, address)
                }
                #[cfg(not(feature = "vpn"))]
                {
                    let _ = (peer, root);
                    return Err(ErrorKind::Unsupported.into());
                }
            }
        };
        // SAFETY: the process credential call takes no pointers.
        let privileged = unsafe { geteuid() } == 0;
        let location = mount_directory(privileged)?
            .join(format!("{POINT_PREFIX}{resource}").as_str());
        // The console user owns the actual FSKit mount point. Its parent
        // belongs to the controller, so the user cannot replace the path
        // while the root service is waiting to unmount it.
        let (point, parent) = if privileged {
            // FSKit can retain the old path briefly after unmounting.
            let sequence = MOUNT_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            (
                location.join(format!("volume-{sequence}").as_str()),
                Some(location),
            )
        } else {
            (location, None)
        };
        let target = String::from(&**point);
        let mounted = pipe::pipe2(ANSWER).await?;
        let Pipe2 { rx, tx } = pipe::pipe2(STOP).await?;
        let id = rx.as_raw_fd();
        let mut drive = Drive {
            id: resource.clone(),
            resource,
            peer,
            path: String::new(),
            target: target.clone(),
            state: MountState::UNMOUNTED,
        };
        if let Some(parent) = &parent {
            builtins::fs::mkdir(parent, PARENT_MODE, false).await?;
        }
        if let Err(error) = builtins::fs::mkdir(&point, DIRECTORY_MODE, false).await {
            if let Some(parent) = &parent {
                let _ = builtins::fs::rmdir(parent).await;
            }
            return Err(error);
        }
        let request = DriveRequest {
            root: root.clone(),
            address,
            ready: mounted.tx.detach(),
            parent: parent.clone(),
        };
        let sent = async {
            queue
                .send(Some(Order::Open(id, tx, Some((drive.clone(), root)))))
                .await?;
            queue.send(Some(Order::Drive(request, target, rx))).await
        }
        .await;
        if let Err(error) = sent {
            let _ = builtins::fs::rmdir(&point).await;
            if let Some(parent) = &parent {
                let _ = builtins::fs::rmdir(parent).await;
            }
            return Err(error);
        }
        let opened = mounted.rx.next().await;
        let closed = mounted.rx.close().await.and(mounted.tx.close().await);
        closed.and(opened?)?;
        Self::ask(queue, |answer| Order::Ready(id, answer)).await??;
        drive.state = MountState::MOUNTED;
        Ok(drive)
    }

    pub(super) fn spawn(
        &self,
        request: DriveRequest,
        point: String,
        stop: TypedRx<Result<()>>,
    ) {
        let queue = self.queue.tx.detach();
        drop(spawn_local(async move {
            let id = stop.as_raw_fd();
            let result = {
                let mut stopped = pin!(stop.next().fuse());
                let parent = request.parent.clone();
                let served =
                    Self::run_macos(request, &point, stopped.as_mut()).await;
                let result = match PathBuf::try_from(point.as_str()) {
                    Ok(target) => {
                        served.and(builtins::fs::rmdir(&target).await)
                    }
                    Err(error) => served.and(Err(error)),
                };
                let result = if let Some(parent) = parent {
                    result.and(builtins::fs::rmdir(&parent).await)
                } else {
                    result
                };
                let fault = result.as_ref().err().map(|error| *error.kind());
                let _ = queue.send(Some(Order::Shut(id, fault))).await;
                if !stopped.is_terminated() {
                    let _ = stopped.await;
                }
                result
            };
            let _ = stop.close().await;
            if let Err(error) = result {
                let _ = queue
                    .send(Some(Order::Fault(format!(
                        "macOS drive {point}: {error}"
                    ))))
                    .await;
            }
        }));
    }

    async fn run_macos(
        request: DriveRequest,
        point: &str,
        stop: core::pin::Pin<&mut impl core::future::Future>,
    ) -> Result<()> {
        // The macFUSE FSKit module runs under the console user. Changing
        // only the credential of a root thread does not deliver FUSE_INIT.
        // SAFETY: the process credential call takes no pointers.
        if unsafe { geteuid() } == 0 {
            let mut ready = Some(request.ready);
            let result = Self::run_console_worker(
                &request.root, request.address, point, &mut ready, stop,
            )
            .await;
            if let (Err(error), Some(ready)) = (&result, ready) {
                let _ = ready.send(Err((*error.kind()).into())).await;
            }
            return result;
        }
        let ready = request.ready;
        let started = async {
            let ends = pipe::pipe2(ANSWER).await?;
            let pool = PoolBuilder {
                cpu_affinity: false,
                max_local_threads: 1,
                rt: RuntimeBuilder::try_default()?,
            }
            .build(Self::run_worker)
            .await?;
            pool.send(Worker {
                request,
                point: String::from(point),
                end: ends.tx,
            })
            .await?;
            Ok::<_, wasm_direct_core::error::Error>((pool, ends.rx))
        }
        .await;
        let (pool, end) = match started {
            Ok(started) => started,
            Err(error) => {
                let _ = ready.send(Err((*error.kind()).into())).await;
                return Err(error);
            }
        };
        let result = {
            let mut finished = pin!(end.next());
            match select(finished.as_mut(), stop).await {
                Either::Left((done, _)) => done,
                Either::Right((_, finished)) => {
                    let unmounted = Self::detach_macos(point).await;
                    Ok(unmounted.and(finished.await?))
                }
            }
        };
        drop(pool);
        end.close().await.and(result?)
    }

    async fn run_console_worker(
        root: &str,
        address: SocketAddr,
        point: &str,
        ready: &mut Option<TypedTx<Result<()>, RawFd>>,
        mut stop: core::pin::Pin<&mut impl core::future::Future>,
    ) -> Result<()> {
        let (uid, gid) = console_user().ok_or(ErrorKind::NotFound)?;
        let point_path = PathBuf::try_from(point)?;
        let ready_path = PathBuf::try_from(format!("{point}.ready"))?;
        let executable = Self::mount_executable()?;
        Self::mount_owner(&point_path, uid, gid, 0o700)?;
        let listener = socket::bind_unix(&ready_path).await?;
        let result = async {
            Self::mount_owner(&ready_path, 0, gid, 0o660)?;
            socket::listen(listener.as_raw_fd(), 1).await?;
            let user = format!("#{uid}");
            let address = format!("{address}");
            let args: [&str; 10] = [
                "-n",
                "-u",
                &user,
                "--",
                &executable,
                WORKER_FLAG,
                root,
                &address,
                point,
                &ready_path,
            ];
            let sudo = crate::os::system_program("sudo").await?;
            let process = process::spawn(&sudo, &args, "/", "", "").await?;
            let start = async {
                let accept = socket::accept(listener.as_raw_fd());
                let exit = async {
                    for _ in 0..START_CHECKS {
                        if process::status(process).await? != RUNNING {
                            return Err::<(), Error>(
                                ErrorKind::ConnectionAborted.into(),
                            );
                        }
                        time::sleep(START_INTERVAL).await?;
                    }
                    Err(ErrorKind::TimedOut.into())
                };
                match select(pin!(accept), pin!(exit)).await {
                    Either::Left((accepted, _)) => {
                        let accepted = accepted?;
                        let (mut peer, mut group) = (0, 0);
                        // SAFETY: the accepted socket stays open while the
                        // kernel writes both credential words.
                        let status = unsafe {
                            getpeereid(
                                accepted.as_raw_fd(),
                                &mut peer,
                                &mut group,
                            )
                        };
                        accepted.close().await?;
                        if status != 0 || peer != uid {
                            return Err(ErrorKind::PermissionDenied.into());
                        }
                        Ok(())
                    }
                    Either::Right((ended, _)) => ended,
                }
            };
            let opened = match select(pin!(start), stop.as_mut()).await {
                Either::Left((opened, _)) => opened,
                Either::Right(_) => Err(ErrorKind::ConnectionAborted.into()),
            };
            let finished = async {
                opened?;
                if let Some(ready) = ready.take() {
                    ready.send(Ok(())).await?;
                }
                loop {
                    let check = async {
                        time::sleep(WAIT_INTERVAL).await?;
                        process::status(process).await
                    };
                    match select(pin!(check), stop.as_mut()).await {
                        Either::Left((Ok(RUNNING), _)) => {}
                        Either::Left((Ok(0), _)) => return Ok(()),
                        Either::Left((Ok(status), _)) => {
                            bail!(Other, "macOS drive worker exited with {status}")
                        }
                        Either::Left((Err(error), _)) => return Err(error),
                        Either::Right(_) => {
                            Self::detach_macos(point).await?;
                            let status =
                                process::wait(process, STOP_TIMEOUT_MS).await?;
                            if status != 0 {
                                bail!(Other, "macOS drive worker exited with {status}");
                            }
                            return Ok(());
                        }
                    }
                }
            }
            .await;
            if finished.is_err() {
                let _ = process::terminate(process).await;
                let _ = process::wait(process, STOP_TIMEOUT_MS).await;
                let _ = Self::detach_macos(point).await;
            }
            finished.and(process::release(process).await)
        }
        .await;
        let closed = listener.close().await;
        let removed = builtins::fs::unlink(&ready_path).await;
        result.and(closed).and(removed)
    }

    fn mount_executable() -> Result<PathBuf> {
        let mut buffer = [0; 4096];
        let mut size = 4096;
        // SAFETY: the buffer holds the requested bytes and dyld writes a
        // terminated string when it returns zero.
        let path = unsafe {
            if _NSGetExecutablePath(buffer.as_mut_ptr(), &mut size) != 0 {
                return Err(ErrorKind::InvalidFilename.into());
            }
            CStr::from_ptr(buffer.as_ptr())
        };
        PathBuf::try_from(path.to_str()?)
    }

    fn mount_owner(
        path: &PathBuf,
        uid: u32,
        gid: u32,
        mode: u16,
    ) -> Result<()> {
        // SAFETY: the owner created the path in its root-owned parent.
        if unsafe { chown(path.as_ptr(), uid, gid) } != 0
            || unsafe { chmod(path.as_ptr(), mode) } != 0
        {
            return Err(Error::last_os_error());
        }
        Ok(())
    }

    async fn detach_macos(point: &str) -> Result<()> {
        let Pipe2 { rx, tx } = pipe::pipe2(ANSWER).await?;
        let pool = PoolBuilder {
            cpu_affinity: false,
            max_local_threads: 1,
            rt: RuntimeBuilder::try_default()?,
        }
        .build(async |args: ThreadArgs<Detach>| {
            let Detach { point, end } = args.signal.next().await?;
            let sent = end.send(Fuse::unmount(&point)).await;
            sent.and(end.close().await)
        })
        .await?;
        pool.send(Detach {
            point: String::from(point),
            end: tx,
        })
        .await?;
        let unmounted = rx.next().await;
        drop(pool);
        rx.close().await.and(unmounted?)
    }

    async fn run_worker(args: ThreadArgs<Worker>) -> Result<()> {
        let Worker {
            request,
            point,
            end,
        } = args.signal.next().await?;
        let DriveRequest {
            root,
            address,
            ready,
            ..
        } = request;
        let served = match Link::open(address).await {
            Ok(link) => {
                Fuse::serve_macos(link, &root, &point, async |status| {
                    ready.send(status).await
                })
                .await
            }
            Err(error) => ready
                .send(Err((*error.kind()).into()))
                .await
                .and(Err(error)),
        };
        let sent = end.send(served).await;
        sent.and(end.close().await)
    }

    /// Resolves the mount path directly inside its source. The filesystem
    /// server avoids issuing a request back through its own FSKit volume.
    pub fn reach(
        &self,
    ) -> impl AsyncFn(PathBuf) -> Result<PathBuf> + Copy + use<> {
        let queue = self.queue.tx.detach();
        async move |path| Self::macos_path(path, &queue).await
    }

    async fn macos_path(
        path: PathBuf,
        queue: &TypedTx<Option<Order>, RawFd>,
    ) -> Result<PathBuf> {
        if !path
            .split('/')
            .any(|component| component.starts_with(POINT_PREFIX))
        {
            return Ok(path);
        }
        for (drive, root) in Self::list(queue).await? {
            if let Some(tail) = mount_tail(&path, &drive.target) {
                if tail.is_empty() {
                    return PathBuf::try_from(root);
                }
                return PathBuf::try_from(format!(
                    "{}{tail}",
                    root.trim_end_matches('/')
                ));
            }
        }
        Ok(path)
    }

    pub(super) async fn link(
        handle: HttpHandle,
        queue: TypedTx<Option<Order>, RawFd>,
    ) -> Result<HttpResponse> {
        Self::serve(handle, queue, Self::answer_macos).await
    }

    async fn answer_macos(
        controller: &mut Controller,
        message: &Rc<Vec<u8>>,
        _: u64,
        completion: &mut Vec<u8>,
        queue: &TypedTx<Option<Order>, RawFd>,
    ) -> Result<()> {
        controller
            .answer(message, completion, &async |path| {
                Self::macos_path(path, queue).await
            })
            .await
    }
}
