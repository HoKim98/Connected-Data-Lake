//! macOS drives backed by a macFUSE FSKit channel.

use alloc::{format, rc::Rc, string::String, vec::Vec};
use core::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    pin::pin,
};

use serde::Deserialize;
use wasm_direct_capacity::volume::Volume;
use wasm_direct_console::mount_state::MountState;
use wasm_direct_core::{
    RuntimeBuilder,
    builtins::{self, pipe},
    default::TryDefault,
    error::{ErrorKind, bail},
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

use super::{
    Drive, Mount, Order,
    consts::{ANSWER, STOP},
};

const LOCAL: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 17832));
const POINT_PREFIX: &str = "/tmp/data-pond-";
const DIRECTORY_MODE: u32 = 0o700;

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
        let target = format!("{POINT_PREFIX}{resource}");
        let point = PathBuf::try_from(target.as_str())?;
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
        let request = DriveRequest {
            root: root.clone(),
            address,
            ready: mounted.tx.detach(),
        };

        builtins::fs::mkdir(&point, DIRECTORY_MODE, false).await?;
        let sent = async {
            queue
                .send(Some(Order::Open(id, tx, Some((drive.clone(), root)))))
                .await?;
            queue.send(Some(Order::Drive(request, target, rx))).await
        }
        .await;
        if let Err(error) = sent {
            let _ = builtins::fs::rmdir(&point).await;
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
                let served =
                    Self::run_macos(request, &point, stopped.as_mut()).await;
                let result = match PathBuf::try_from(point.as_str()) {
                    Ok(target) => {
                        served.and(builtins::fs::rmdir(&target).await)
                    }
                    Err(error) => served.and(Err(error)),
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
        } = request;
        let served = match Link::open(address).await {
            Ok(link) => Fuse::serve_macos(link, &root, &point, ready).await,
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
        let point = path
            .strip_prefix("/private")
            .filter(|point| point.starts_with(POINT_PREFIX))
            .unwrap_or(&path);
        if !point.starts_with(POINT_PREFIX) {
            return Ok(path);
        }
        for (drive, root) in Self::list(queue).await? {
            if let Some(tail) = point.strip_prefix(drive.target.as_str()) {
                if tail.is_empty() {
                    return PathBuf::try_from(root);
                }
                if tail.starts_with('/') {
                    return PathBuf::try_from(format!(
                        "{}{tail}",
                        root.trim_end_matches('/')
                    ));
                }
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
