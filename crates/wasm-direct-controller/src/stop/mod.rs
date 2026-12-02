//! The stop of the controller.

mod consts;

#[cfg(all(feature = "mount", windows))]
use alloc::vec::Vec;

use wasm_direct_core::{fd::RawFd, pipe::TypedTx, result::Result};
use wasm_direct_http::{HttpHandle, HttpResponse};

use crate::http::Http;

#[cfg(feature = "vpn")]
use self::consts::{CONTENT_TYPE, JSON};
#[cfg(all(feature = "mount", windows))]
use self::consts::{CLOSE, DRIVES};
use self::consts::ROUTE;

// 교시: "트레이 메뉴는 "Open" (콘솔 열기), "About", "Stop" 을 순서대로 두어야
// 한다." and "모든 권한과 기능이 콘솔에서 제어할 수 있어야 하며" and "제거
// 과정엔 종료 과정이 당연히 포함된다."
/// The stop of the controller, which the local HTTP owner answers at
/// `/v1/stop`: the answer leaves first, then the root owner takes the outcome
/// `Ok(())` through its pipe, so the controller ends with its log closed. It
/// holds no task, timer or poll, so the controller at rest spends zero CPU on
/// it.
pub struct Stop;

/// The query of a stop from the successor of this controller: the id of its
/// process, where the handover copies the handles it hands, and whether it
/// takes a device left open in its process, which a successor of an earlier
/// release leaves unnamed.
#[cfg(feature = "vpn")]
#[derive(serde::Deserialize)]
struct Successor {
    #[serde(default)]
    kept: bool,
    process: Option<u32>,
}

impl Stop {
    /// Registers the stop at `/v1/stop` of the local HTTP owner, handing its
    /// outcome to the sending end `root` of the root owner.
    pub fn register(http: &mut Http, root: TypedTx<Result<()>, RawFd>) {
        http.register(ROUTE, move || {
            Some(move |handle| Self::send(handle, root))
        })
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    /// Registers the stop at `/v1/stop` in place of the one of `register`
    /// once the VPN owner stands: the answer carries the handover of that
    /// owner through `handing` in its body, ahead of the stop.
    #[cfg(feature = "vpn")]
    pub fn register_handing(
        http: &mut Http,
        root: TypedTx<Result<()>, RawFd>,
        handing: crate::vpn::Handing,
        #[cfg(all(feature = "mount", windows))] drives: Option<crate::mount::Handing>,
    ) {
        http.register(ROUTE, move || {
            let (root, handing) = (root.detach(), handing.detach());
            #[cfg(all(feature = "mount", windows))]
            let drives = drives.as_ref().map(crate::mount::Handing::detach);
            Some(move |handle| {
                let (root, handing) = (root.detach(), handing.detach());
                cfg_select! {
                    all(feature = "mount", windows) => {
                        let drives =
                            drives.as_ref().map(crate::mount::Handing::detach);
                        Self::hand(handle, root, handing, drives)
                    }
                    _ => Self::hand(handle, root, handing),
                }
            })
        })
    }

    /// Answers the request `handle` with 200 and the handover `handing`
    /// writes in its body, or a fault of it, then hands the root owner the
    /// outcome `Ok(())` through `root`.
    #[cfg(feature = "vpn")]
    async fn hand(
        handle: HttpHandle,
        root: TypedTx<Result<()>, RawFd>,
        handing: crate::vpn::Handing,
        #[cfg(all(feature = "mount", windows))] drives: Option<crate::mount::Handing>,
    ) -> Result<HttpResponse> {
        // A stop that names no process, from a successor of an earlier
        // release or from the tray, stops at once with zero handover.
        let Ok(Successor {
            kept,
            process: Some(process),
        }) = handle.query()
        else {
            return Self::send(handle, root).await;
        };
        // The update owner leaves the successor running through the
        // handover, and ends it again by its period once the handover fails.
        #[cfg(feature = "update")]
        crate::update::Update::handing(true);
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
        // 끊기지 않게 하는 것을 포함한다."
        // The drives end ahead of the VPN owner, whose network carries the
        // link of a drive of a peer, and ride beside its pairs in the one
        // JSON object of the answer.
        #[cfg(all(feature = "mount", windows))]
        let carried = match &drives {
            Some(drives) => match drives.hand().await {
                Ok(carried) => Some(carried),
                Err(error) => {
                    #[cfg(feature = "update")]
                    crate::update::Update::handing(false);
                    return Http::fault(handle, error).await;
                }
            },
            None => None,
        };
        let handover = match handing.hand(process, kept).await {
            Ok(handover) => handover,
            Err(error) => {
                #[cfg(feature = "update")]
                crate::update::Update::handing(false);
                return Http::fault(handle, error).await;
            }
        };
        #[cfg(all(feature = "mount", windows))]
        let handover = Self::carry(handover, carried);
        // The stop of the root owner follows the handover whether its answer
        // lands or not: the device and the pairs left this controller with
        // it, so a fault of the answer leaves no controller standing without
        // its network.
        let answered = async {
            let mut response = Http::ok(handle).await?;
            response.append_header(CONTENT_TYPE, JSON);
            response.body(handover).await
        };
        let answered = answered.await;
        root.send(Ok(())).await?;
        answered
    }

    /// The JSON object `handover` of the VPN owner with the drives `carried`
    /// of the mount owner, when given, as its last field.
    #[cfg(all(feature = "mount", windows))]
    fn carry(mut handover: Vec<u8>, carried: Option<Vec<u8>>) -> Vec<u8> {
        if let Some(carried) = carried
            && handover.pop_if(|last| *last == CLOSE).is_some()
        {
            handover.reserve(DRIVES.len() + carried.len() + 1);
            handover.extend_from_slice(DRIVES);
            handover.extend_from_slice(&carried);
            handover.push(CLOSE);
        }
        handover
    }

    /// Answers the request `handle` with 200, then hands the root owner the
    /// outcome `Ok(())` through `root`.
    async fn send(
        handle: HttpHandle,
        root: TypedTx<Result<()>, RawFd>,
    ) -> Result<HttpResponse> {
        let response = Http::ok(handle).await?.send().await?;
        root.send(Ok(())).await?;
        Ok(response)
    }
}

#[cfg(test)]
mod cases {
    use core::net::SocketAddr;

    use wasm_direct_core::{
        RuntimeBuilder, builtins::pipe, default::TryDefault, fd::AsRawFd,
        futures::future::join, result::Result,
    };
    use wasm_direct_http::{
        HttpClient, HttpRoutePattern, HttpServer, StaticHttpRouter,
    };

    use super::{Stop, consts::ROUTE};

    /// Requests the stop over one connection to `address` and answers its
    /// status.
    async fn fetch(address: SocketAddr) -> Result<u16> {
        let mut client = HttpClient::connect(address).await?;
        let request = client.post("/v1/stop").send().await?;
        let status = request.response().await?.status();
        client.close().await?;
        Ok(status)
    }

    /// The stop answers 200 and then hands the root owner `Ok(())`; the case
    /// serves its one connection to the end in place, so it ends with every
    /// work of the connection done.
    #[test]
    fn stop_reaches_the_root() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], 17_324));
        runtime.block_on(async {
            let queue = pipe::pipe2::<Result<()>>(1).await.unwrap();
            let root = queue.tx.detach();
            let router = StaticHttpRouter::<&str>::default();
            let mut server = HttpServer::bind_with_router(address, 8, router)
                .await
                .unwrap();
            let route = HttpRoutePattern::from_static(ROUTE);
            server.register(ROUTE, route, move || {
                Some(move |handle| Stop::send(handle, root))
            });
            let server = async move {
                let fd = server.accept().await?.unwrap();
                server.handle_raw_once(fd.as_raw_fd()).await;
                fd.close().await?;
                server.close().await
            };
            let (server, status) = join(server, fetch(address)).await;
            server.unwrap();
            assert_eq!(status.unwrap(), 200);
            assert!(queue.rx.next().await.unwrap().is_ok());
            queue.rx.close().await.unwrap();
            queue.tx.close().await.unwrap();
        })
    }
}
