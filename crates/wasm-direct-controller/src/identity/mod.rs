//! The identity of the controller and of its machine.

mod consts;

use alloc::{format, string::String, sync::Arc, vec, vec::Vec};

use serde::Serialize;
use wasm_direct_console::controller_info::ControllerInfo;
use wasm_direct_core::{
    clap::ArgMatches, result::Result, serde::BytesSerialize,
};
use wasm_direct_host::host::Host;
use wasm_direct_http::{HttpHandle, HttpResponse};

use crate::http::Http;

use self::consts::{
    ARCH, CAPABILITIES, CONTENT_TYPE, CONTROLLER, DASH, DASHES, JSON, PLATFORM,
    ROUTE, ROUTING, SUBSYSTEMS,
};

// 교시: "물론 로컬 컨트롤러가 있으면 이를 항상 우선한다." and "항상 내가
// console.mobilex.kr 에서 내 Windows PC 의 모든 제어가 즉각 가능하게 한다."
/// The answer of `GET /v1/info` as the console of console.mobilex.kr reads
/// it: `controller` marks a controller, `controllerId` names it and
/// `subsystems` selects its console views.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Answer<'a> {
    controller: bool,
    controller_id: &'a str,
    capabilities: &'static [&'static str],
    subsystems: &'a [&'static str],
    #[serde(flatten)]
    info: &'a ControllerInfo,
}

// 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라. 고유 UUID 를 지원하는
// 경우 그 값을 그대로 사용하고, 그렇지 않다면 식별가능하고 불변하며 고유한
// 물리적 값들을 활용해 재현가능한 UUID 를 사용하라." and "여기서 key 값은
// 컨트롤러의 UUID 를 사용한다." "해당 UUID 는 당연히 머신별 고유값이어야
// 한다." and "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와
// HTTP 프로토콜 상에서 통신하는 것을 원칙으로 한다."
/// The identity of the controller and of its machine in the JSON form of the
/// console `ControllerInfo`, which the local HTTP owner answers at
/// `GET /v1/info`: the UUID that the operating system keeps for the machine,
/// read through `wasm-direct-host` (`/etc/machine-id` on Linux, the hardware
/// UUID on macOS, `MachineGuid` on Windows), names both the controller and its
/// machine, beside the host name, the operating system and the processor
/// architecture.
#[derive(Clone)]
pub struct Identity {
    info: Arc<ControllerInfo>,
}

impl Identity {
    /// Reads the identity of the machine and its host name once, at the
    /// start of the controller.
    pub async fn read() -> Result<Self> {
        let host = Host::read().await?;
        let mut id = format!("{:032x}", host.id());
        for dash in DASHES.into_iter().rev() {
            id.insert(dash, DASH);
        }
        let info = ControllerInfo {
            arch: ARCH,
            id: id.clone(),
            machine: id,
            name: String::from(host.name()),
            platform: PLATFORM,
            subsystems: Vec::new(),
        };
        Ok(Self {
            info: Arc::new(info),
        })
    }

    /// The console `ControllerInfo` of this controller: `id`, its key in the
    /// relay, and `machine`, the identity its resources name.
    pub fn info(&self) -> &ControllerInfo {
        &self.info
    }

    /// Registers the identity at `GET /v1/info` of the local HTTP owner.
    pub async fn register(
        self,
        http: &mut Http,
        switches: &ArgMatches,
    ) -> Result<()> {
        let subsystems = Self::subsystems(switches);
        let body = self.json(&subsystems).await?;
        http.register(ROUTE, move || {
            let body = Arc::clone(&body);
            Some(move |handle| Self::send(handle, Arc::clone(&body)))
        });
        Ok(())
    }

    async fn json(&self, subsystems: &[&'static str]) -> Result<Arc<Vec<u8>>> {
        let answer = Answer {
            controller: CONTROLLER,
            controller_id: &self.info.id,
            capabilities: &CAPABILITIES,
            subsystems,
            info: &self.info,
        };
        Ok(Arc::new(answer.to_json_bytes().await?))
    }

    fn subsystems(switches: &ArgMatches) -> Vec<&'static str> {
        let mut subsystems = vec![ROUTING];
        for (switch, names) in SUBSYSTEMS {
            if switches.try_get_one::<bool>(switch).ok().flatten()
                == Some(&true)
            {
                subsystems.extend_from_slice(names);
            }
        }
        subsystems
    }

    /// Answers the request `handle` with the identity in JSON.
    async fn send(
        handle: HttpHandle,
        body: Arc<Vec<u8>>,
    ) -> Result<HttpResponse> {
        let mut response = Http::ok(handle).await?;
        response.append_header(CONTENT_TYPE, JSON);
        response.body(body.as_slice()).await
    }
}

#[cfg(test)]
mod cases {
    use alloc::{format, string::String, sync::Arc, vec, vec::Vec};
    use core::net::SocketAddr;

    use wasm_direct_console::controller_info::ControllerInfo;
    use wasm_direct_core::{
        RuntimeBuilder,
        clap::{Arg, ArgAction, Command},
        default::TryDefault,
        fd::AsRawFd,
        futures::future::join,
        result::Result,
        serde::{BytesDeserialize, BytesSerialize},
    };
    use wasm_direct_http::{
        HeaderMap, HttpClient, HttpRoutePattern, HttpServer, StaticHttpRouter,
    };

    use super::{
        Identity,
        consts::{ARCH, PLATFORM, ROUTE},
    };

    /// Requests the identity over one connection to `address`.
    async fn fetch(address: SocketAddr) -> Result<(u16, String, Vec<u8>)> {
        let mut client = HttpClient::connect(address).await?;
        let response = client.get("/v1/info").send().await?.response().await?;
        let kind = response.headers().get_str("content-type");
        let kind = String::from(kind.unwrap_or(""));
        let answer = (response.status(), kind, response.body().await?);
        client.close().await?;
        Ok(answer)
    }

    /// On every platform the identity names the controller and its machine by
    /// one lowercase UUID and carries the host name without blanks around it
    /// and the platform and architecture of the build.
    #[test]
    fn identity_of_this_machine() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let identity = Identity::read().await.unwrap();
            let info = identity.info();
            let id = info.id.char_indices();
            let dashes = id.filter(|(_, digit)| !digit.is_ascii_hexdigit());
            let dashes: Vec<_> = dashes.map(|(at, _)| at).collect();
            assert_eq!((dashes, info.id.len()), (vec![8, 13, 18, 23], 36));
            assert_eq!(info.id, info.id.to_lowercase());
            assert_eq!(info.machine, info.id);
            assert!(!info.name.is_empty());
            assert_eq!(info.name.trim(), info.name);
            assert_eq!((info.arch, info.platform), (ARCH, PLATFORM));
        })
    }

    /// The identity answers `GET /v1/info` in JSON, the form the console
    /// reads, with `controller` true and `controllerId` ahead of the
    /// `ControllerInfo`; the case serves its one connection to the end in
    /// place, so it ends with every work of the connection done.
    #[test]
    fn identity_in_json() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], 17_321));
        runtime.block_on(async {
            let identity = Identity::read().await.unwrap();
            let info = identity.info().clone();
            let switches = Command::new("controller")
                .arg(
                    Arg::new("workspace").long("workspace").action(ArgAction::SetTrue),
                )
                .arg(
                    Arg::new("desktop").long("desktop").action(ArgAction::SetTrue),
                )
                .try_get_matches_from(["controller", "--workspace"])
                .unwrap();
            let subsystems = Identity::subsystems(&switches);
            let body = identity.json(&subsystems).await.unwrap();
            let router = StaticHttpRouter::<()>::default();
            let mut server = HttpServer::bind_with_router(address, 8, router)
                .await
                .unwrap();
            let route = HttpRoutePattern::from_static(ROUTE);
            server.register((), route, move || {
                let body = Arc::clone(&body);
                Some(move |handle| Identity::send(handle, Arc::clone(&body)))
            });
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
            let head = format!(
                r#"{{"controller":true,"controllerId":"{}","capabilities":["telemetry"],"subsystems":["routing","inventory","modec"],"#,
                info.id,
            );
            let whole = info.to_json_bytes().await.unwrap();
            assert_eq!(served, [head.as_bytes(), &whole[1..]].concat());
            let read: ControllerInfo = served.parse_json_bytes().await.unwrap();
            assert_eq!((read.id, read.name), (info.id, info.name));
        })
    }
}
