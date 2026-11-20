//! The counts of the status bar item of the extension, read from the routes
//! of the local controller.

mod consts;

use alloc::{format, string::String, vec::Vec};
use core::net::SocketAddr;

use serde::de::{DeserializeOwned, IgnoredAny};
use wasm_direct_console::sample::Sample;
use wasm_direct_core::{result::Result, serde::BytesDeserialize};
use wasm_direct_http::HttpClient;

use self::consts::{
    ABSENT, MOUNTS, MOUNTS_ICON, PAIRS, PAIRS_ICON, SESSIONS_ICON, TELEMETRY,
};

// 교시: "하단 바 (VPN 연결 수, 원격 데스크톱 세션 숫자, 파일시스템 마운트 수
// 등 수량을 아주 간단히 보여주고, 클릭한 경우 vscode extension 전용
// 대시보드로 안내, 여기서 대시보드는 콘솔의 것과 그대로 연동)"
/// The counts of the status bar item, each asked over one connection of
/// wasm-direct-http: the VPN pairs that `GET /v1/vpn/pairs` counts, the
/// remote desktop sessions of the console `Sample` that `GET /v1/telemetry`
/// answers, and the drives the local controller holds mounted, the length
/// of the JSON list that `GET /v1/mounts` answers; a route the controller
/// serves with its switch off answers 404, the count zero.
pub struct Status {
    mounts: usize,
    pairs: usize,
    sessions: u32,
}

impl Status {
    /// Reads the counts from the local controller at `address`.
    pub async fn read(address: SocketAddr) -> Result<Self> {
        let mounts: Option<Vec<IgnoredAny>> =
            Self::fetch(address, MOUNTS).await?;
        let pairs = Self::fetch(address, PAIRS).await?;
        let telemetry: Option<Sample> = Self::fetch(address, TELEMETRY).await?;
        Ok(Self {
            mounts: mounts.map_or(0, |mounts| mounts.len()),
            pairs: pairs.unwrap_or_default(),
            sessions: telemetry.map_or(0, |sample| sample.desktop_sessions),
        })
    }

    /// Asks `GET route` of the controller at `address` over one connection
    /// and reads the JSON of its answer, `None` for the status of a route
    /// served with its switch off.
    async fn fetch<T>(address: SocketAddr, route: &str) -> Result<Option<T>>
    where
        T: DeserializeOwned,
    {
        let mut client = HttpClient::connect(address).await?;
        let response = client.get(route).send().await?.response().await?;
        let status = response.status();
        let body = response.body().await?;
        client.close().await?;
        match status {
            ABSENT => Ok(None),
            _ => body.parse_json_bytes().await.map(Some),
        }
    }

    /// The text of the status bar item, the codicon of each count before it.
    pub fn text(&self) -> String {
        let Self {
            mounts,
            pairs,
            sessions,
        } = self;
        format!(
            "{PAIRS_ICON} {pairs} {SESSIONS_ICON} {sessions} {MOUNTS_ICON} \
             {mounts}"
        )
    }
}

#[cfg(test)]
mod cases {
    use alloc::vec::Vec;
    use core::net::SocketAddr;

    use wasm_direct_core::{
        RuntimeBuilder, default::TryDefault, fd::AsRawFd,
        futures::future::join, result::Result,
    };
    use wasm_direct_http::{
        HttpHandle, HttpResponse, HttpRoutePattern, HttpServer,
        StaticHttpRouter,
    };

    use super::{
        Status,
        consts::{ABSENT, MOUNTS, PAIRS, TELEMETRY},
    };

    /// The listing of two drives in JSON, as `GET /v1/mounts` answers it.
    const DRIVES: &[u8] = br#"[{"resource":"a"},{"resource":"b"}]"#;

    /// The console `Sample` of a machine with one remote desktop session, as
    /// `GET /v1/telemetry` answers it.
    const SAMPLE: &[u8] = br#"{"cpuCount":4,"desktopSessions":1,"disks":[],"sampledAt":0,"totalMemoryBytes":0}"#;

    /// Answers the request `handle` with the listing of two drives.
    async fn drives(handle: HttpHandle) -> Result<HttpResponse> {
        let mut response = handle.response(200).await?;
        response.append_header("connection", "close");
        response.body(Vec::from(DRIVES)).await
    }

    /// Answers the request `handle` as a controller with its VPN switch off.
    async fn absent(handle: HttpHandle) -> Result<HttpResponse> {
        let mut response = handle.response(ABSENT).await?;
        response.append_header("connection", "close");
        response.send().await
    }

    /// Answers the request `handle` with the sample of one session.
    async fn sample(handle: HttpHandle) -> Result<HttpResponse> {
        let mut response = handle.response(200).await?;
        response.append_header("connection", "close");
        response.body(Vec::from(SAMPLE)).await
    }

    /// The address before any controller listens there answers the fault of
    /// its connection, the machine the extension meets with the controller
    /// absent; a controller with its VPN switch off that lists two drives
    /// and samples one remote desktop session then reads as zero pairs and
    /// those counts in the text of the status bar.
    #[test]
    fn counts_of_a_controller() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], 17_323));
        runtime.block_on(async {
            assert!(Status::read(address).await.is_err());
            let router = StaticHttpRouter::<&str>::default();
            let mut server = HttpServer::bind_with_router(address, 8, router)
                .await
                .unwrap();
            let route = HttpRoutePattern::from_static(MOUNTS);
            server.register(MOUNTS, route, || Some(drives));
            let route = HttpRoutePattern::from_static(PAIRS);
            server.register(PAIRS, route, || Some(absent));
            let route = HttpRoutePattern::from_static(TELEMETRY);
            server.register(TELEMETRY, route, || Some(sample));
            let server = async move {
                for _ in [MOUNTS, PAIRS, TELEMETRY] {
                    let fd = server.accept().await?.unwrap();
                    server.handle_raw_once(fd.as_raw_fd()).await;
                    fd.close().await?;
                }
                server.close().await
            };
            let (server, status) = join(server, Status::read(address)).await;
            server.unwrap();
            assert_eq!(
                status.unwrap().text(),
                "$(shield) 0 $(device-desktop) 1 $(folder) 2"
            );
        });
    }
}
