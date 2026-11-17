//! The telemetry of the machine.

mod consts;

use alloc::{string::String, vec::Vec};

use wasm_direct_capacity::{capacity::Capacity, volume::Volume};
use wasm_direct_console::{disk::Disk, sample::Sample};
use wasm_direct_core::{builtins, result::Result, serde::BytesSerialize};
use wasm_direct_http::{HttpHandle, HttpResponse};

use crate::http::Http;

use self::consts::{CONTENT_TYPE, JSON, ROUTE, SESSIONS};

// 교시: "하단 바 (VPN 연결 수, 원격 데스크톱 세션 숫자, 파일시스템 마운트 수
// 등 수량을 아주 간단히 보여주고" and "인지가능한 모든 리소스를 등록해야
// 하므로, 클러스터 등록이나 파일시스템 등록, 설정 가져오기, 새로고침 따위를
// 사용자가 직접 하는 경우가 없어야 한다." and "아무 요청이 없는
// 상태에서는 프로세서 사용량이 0에 가까워야 한다."
/// The telemetry of the machine in the JSON form of the console `Sample`,
/// which the local HTTP owner answers at `GET /v1/telemetry`: the logical
/// cores, the memory and the volumes of the machine, read through
/// `wasm-direct-capacity` at each request, beside the remote desktop sessions
/// and the wall clock millisecond of the read. It holds no task, timer or
/// poll, so the controller at rest spends zero CPU on it.
pub struct Telemetry;

impl Telemetry {
    /// Registers the telemetry at `GET /v1/telemetry` of the local HTTP
    /// owner.
    pub fn register(http: &mut Http) {
        http.register(ROUTE, || Some(Self::send))
    }

    /// Answers the request `handle` with the sample of this instant in JSON,
    /// or with the status of the error of its read.
    async fn send(handle: HttpHandle) -> Result<HttpResponse> {
        let body = match Self::sample().await {
            Ok(body) => body,
            Err(error) => return Ok(handle.handle_error(error).await),
        };
        let mut response = Http::ok(handle).await?;
        response.append_header(CONTENT_TYPE, JSON);
        response.body(body).await
    }

    /// Reads the sample of this instant in JSON.
    async fn sample() -> Result<Vec<u8>> {
        let capacity = Capacity::read().await?;
        let volumes = Volume::list().await?;
        let disks = volumes.iter().map(|volume| Disk {
            available_bytes: volume.available(),
            mount_point: String::from(volume.mount_point()),
            name: String::from(volume.name()),
            total_bytes: volume.total(),
        });
        let now = builtins::clock::wall_clock_now().await?;
        let sample = Sample {
            cpu_count: capacity.cores(),
            desktop_sessions: SESSIONS,
            disks: disks.collect(),
            sampled_at: now.as_millisecond(),
            total_memory_bytes: capacity.memory(),
        };
        sample.to_json_bytes().await
    }
}

#[cfg(test)]
mod cases {
    use alloc::{string::String, vec::Vec};
    use core::net::SocketAddr;

    use wasm_direct_capacity::{capacity::Capacity, volume::Volume};
    use wasm_direct_console::sample::Sample;
    use wasm_direct_core::{
        RuntimeBuilder, builtins, default::TryDefault, fd::AsRawFd,
        futures::future::join, result::Result, serde::BytesDeserialize,
    };
    use wasm_direct_http::{
        HeaderMap, HttpClient, HttpRoutePattern, HttpServer, StaticHttpRouter,
    };

    use super::{
        Telemetry,
        consts::{ROUTE, SESSIONS},
    };

    /// Requests the telemetry over one connection to `address`.
    async fn fetch(address: SocketAddr) -> Result<(u16, String, Vec<u8>)> {
        let mut client = HttpClient::connect(address).await?;
        let request = client.get("/v1/telemetry").send().await?;
        let response = request.response().await?;
        let kind = response.headers().get_str("content-type");
        let kind = String::from(kind.unwrap_or(""));
        let answer = (response.status(), kind, response.body().await?);
        client.close().await?;
        Ok(answer)
    }

    /// The telemetry answers `GET /v1/telemetry` in JSON, the form the
    /// console reads, with the cores and the memory of this machine, each of
    /// its volumes named once with some bytes and at most those bytes free,
    /// zero remote desktop sessions and the millisecond of the read; the case
    /// serves its one connection to the end in place, so it ends with every
    /// work of the connection done.
    #[test]
    fn telemetry_in_json() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], 47_322));
        runtime.block_on(async {
            let start = builtins::clock::wall_clock_now().await.unwrap();
            let router = StaticHttpRouter::<()>::default();
            let mut server = HttpServer::bind_with_router(address, 8, router)
                .await
                .unwrap();
            let route = HttpRoutePattern::from_static(ROUTE);
            server.register((), route, || Some(Telemetry::send));
            let server = async move {
                let fd = server.accept().await?.unwrap();
                server.handle_raw_once(fd.as_raw_fd()).await;
                fd.close().await?;
                server.close().await
            };
            let (server, answer) = join(server, fetch(address)).await;
            server.unwrap();
            let (status, kind, served) = answer.unwrap();
            assert_eq!((status, kind.as_str()), (200, "application/json"));
            let sample: Sample = served.parse_json_bytes().await.unwrap();
            let capacity = Capacity::read().await.unwrap();
            let read = (sample.cpu_count, sample.total_memory_bytes);
            assert_eq!(read, (capacity.cores(), capacity.memory()));
            assert_ne!(read, (0, 0));
            assert_eq!(sample.desktop_sessions, SESSIONS);
            assert!(sample.sampled_at >= start.as_millisecond());
            let volumes = Volume::list().await.unwrap();
            let names = volumes.iter().map(|volume| volume.name());
            let disks = sample.disks.iter().map(|disk| disk.name.as_str());
            assert!(names.eq(disks.clone()));
            assert!(!sample.disks.is_empty());
            for disk in &sample.disks {
                assert!(!disk.mount_point.is_empty());
                assert!(disk.available_bytes <= disk.total_bytes);
                assert_ne!(disk.total_bytes, 0);
                let named = disks.clone().filter(|name| *name == disk.name);
                assert_eq!(named.count(), 1);
            }
        })
    }
}
