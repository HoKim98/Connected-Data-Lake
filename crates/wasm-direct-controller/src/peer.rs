//! Controller endpoints carry resource data directly between native peers.

mod consts;

use self::consts::*;
use alloc::{
    boxed::Box, collections::BTreeSet, format, string::String, vec::Vec,
};
use core::{future::Future, net::Ipv4Addr, pin::Pin, time::Duration};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wasm_direct_console::{Document, control::Operation};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail, error},
    fd::{AsRawFd, RawFd},
    future::spawn_local,
    futures::{StreamExt, stream::FuturesUnordered},
    result::Result,
};
use wasm_direct_http::{HttpServer, StaticHttpRouter};
use wasm_direct_tls::{Credentials, Halt, Request};

// 교시: "콘솔은 리소스 취합과 컨트롤러 중계, 그리고 관련된 필수 시설과
// UI/UX 외엔 아무 기능도 없어야 한다."
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Endpoint {
    pub controller: String,
    pub instance: String,
    pub addresses: Vec<String>,
}

pub struct Listener {
    pub instance: String,
    port: u16,
}

impl Listener {
    pub async fn bind() -> Result<(Self, HttpServer<StaticHttpRouter>)> {
        let mut random = [0; INSTANCE_BYTES];
        builtins::clock::fill_random(&mut random).await?;
        let server =
            HttpServer::bind(([0, 0, 0, 0], 0).into(), LISTENER_BACKLOG)
                .await?;
        let port = local_port(server.as_raw_fd())?;
        Ok((
            Self {
                instance: wasm_direct_fs::hex(&random),
                port,
            },
            server,
        ))
    }

    pub fn endpoint(&self, controller: &str, document: &Document) -> Endpoint {
        let mut addresses =
            alloc::vec![format!("http://127.0.0.1:{}", self.port)];
        // 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시 홀펀칭해
        // 고성능 VPN 을 뚫어 사용하라고 했다."
        // An observed neighbour owns its addresses. Only this host's native
        // interfaces advertise the listener bound on this controller.
        let interfaces: BTreeSet<_> = document
            .graph
            .vertices
            .iter()
            .filter(|vertex| {
                vertex.realm.is_owned()
                    && matches!(
                        vertex.body,
                        polylogy_graph::Body::NetInterface(_)
                    )
            })
            .map(|vertex| vertex.id.as_str())
            .collect();
        for resource in document.resources.values() {
            if !interfaces.contains(resource.id.as_str()) {
                continue;
            }
            for address in resource.details["addresses"]
                .as_array()
                .into_iter()
                .flatten()
            {
                let Some(address) = address.as_str() else {
                    continue;
                };
                let address = address.split('/').next().unwrap_or(address);
                let Ok(address) = address.parse::<Ipv4Addr>() else {
                    continue;
                };
                if !address.is_unspecified() && !address.is_multicast() {
                    addresses.push(format!("http://{address}:{}", self.port));
                }
            }
        }
        addresses.sort();
        addresses.dedup();
        Endpoint {
            controller: controller.into(),
            instance: self.instance.clone(),
            addresses,
        }
    }
}

// 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시 홀펀칭해
// 고성능 VPN 을 뚫어 사용하라고 했다. VPN 홀펀칭 외 목적의 중계란 없다."
pub async fn direct(endpoint: &Endpoint) -> Result<Option<String>> {
    probe(endpoint, PROBE_TIMEOUT_MS).await
}

// 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시 홀펀칭해
// 고성능 VPN 을 뚫어 사용하라고 했다."
// A new tunnel retains acquisition through the native handshake. If the
// first TCP operation completes before that handshake, submit one fresh
// connection within the remaining deadline rather than ending the request.
#[cfg(feature = "vpn")]
pub async fn tunneled(endpoint: &Endpoint) -> Result<Option<String>> {
    let deadline = crate::tool::now_ms()
        .await
        .saturating_add(TUNNEL_TIMEOUT_MS);
    let address = probe(endpoint, TUNNEL_TIMEOUT_MS).await?;
    if address.is_some() {
        return Ok(address);
    }
    let remaining = deadline.saturating_sub(crate::tool::now_ms().await);
    if remaining == 0 {
        return Ok(None);
    }
    probe(endpoint, remaining).await
}

async fn probe(endpoint: &Endpoint, timeout: u64) -> Result<Option<String>> {
    if !wasm_direct_console::control::valid_id(&endpoint.instance)
        || endpoint.addresses.len() > MAX_ADDRESSES
    {
        return Err(ErrorKind::InvalidInput.into());
    }
    let mut probes = FuturesUnordered::new();
    for address in &endpoint.addresses {
        let Some(socket) = address.strip_prefix("http://") else {
            continue;
        };
        let Ok(socket) = socket.parse::<core::net::SocketAddrV4>() else {
            continue;
        };
        if socket.ip().is_unspecified()
            || socket.ip().is_multicast()
            || socket.port() == 0
        {
            continue;
        }
        let endpoint = endpoint.clone();
        let address = address.clone();
        probes.push(spawn_local(async move {
            let url = format!("{address}/peer/{}", endpoint.instance);
            let deadline = Deadline {
                at: crate::tool::now_ms().await.saturating_add(timeout),
            };
            let response = Request {
                method: "GET",
                url: &url,
                headers: &[],
                body: &[],
            }
            .halting_bounded_with_credentials(
                &Credentials {
                    ca_pem: &[],
                    client_cert_pem: &[],
                    client_key_pem: &[],
                },
                &deadline,
                PROBE_BYTES,
            )
            .await;
            // 교시: "직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
            #[cfg(feature = "lifecycle-trace")]
            {
                let status = match &response {
                    Ok(Some(response)) => format!(
                        "HTTP {}, {} bytes",
                        response.status,
                        response.body.len()
                    ),
                    Ok(None) => "deadline elapsed".into(),
                    Err(error) => format!("{error}"),
                };
                let bytes = format!("peer probe {address}: {status}\n");
                let _ = builtins::pipe::write(
                    bytes.as_bytes(),
                    2,
                    bytes.len() as u64,
                    false,
                )
                .await;
            }
            match response {
                Ok(Some(response)) if response.status == 200 => {
                    let value: serde_json::Value =
                        serde_json::from_slice(&response.body).ok()?;
                    (value["controller"] == endpoint.controller
                        && value["instance"] == endpoint.instance)
                        .then_some(address)
                }
                _ => None,
            }
        }));
    }
    while let Some(result) = probes.next().await {
        if result.is_some() {
            return Ok(result);
        }
    }
    Ok(None)
}

// 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며, 콘솔은
// stateless frontend 일 뿐이다."
#[derive(Default)]
pub struct Connections;

impl Connections {
    pub async fn address(
        &self,
        settings: &crate::Settings,
        _subject: &str,
        token: &str,
        controller: &str,
        local: Endpoint,
        #[cfg(feature = "vpn")] vpn: Option<&crate::vpn::Sessions>,
    ) -> Result<String> {
        // 교시: "한 컨트롤러가 다른 컨트롤러의 망을 사용할 수 있어야 한다."
        #[cfg(all(feature = "vpn", windows))]
        if let Some(vpn) = vpn
            && let Some(endpoint) = vpn.lan(controller).await?
            && let Some(address) = direct(&endpoint).await?
        {
            return Ok(address);
        }
        // 교시: "VPN 활성화 시 네트워크 토폴로지에도 점선으로 표기해야
        // 한다." A configured tunnel owns its peer route after the same
        // native HTTP identity exchange used by every direct route.
        // 교시: "각 서브시스템은 반드시 cfg feature 로 gated 되어야 한다."
        #[cfg(feature = "vpn")]
        if let Some(vpn) = vpn
            && let Some(endpoint) = vpn.endpoint(controller).await
        {
            if let Some(address) = direct(&endpoint).await? {
                vpn.recover(settings, token, controller, true).await?;
                vpn.connected(settings, controller, Some(&address)).await;
                return Ok(address);
            }
            vpn.connected(settings, controller, None).await;
        }
        // 교시: "애초에 모든 코드에 lock, mutex, rwlock, semaphore,
        // 공유자원이나 이와 비슷한 것을 구현할 수 없다."
        // The VPN owner supplies its completed endpoint. A direct connection
        // obtains the current peer publication rather than another mutable
        // cache.
        let endpoint: Endpoint = serde_json::from_value(
            broker(
                settings,
                token,
                controller,
                Operation::PeerInfo,
                &Value::Null,
            )
            .await?,
        )?;
        if endpoint.controller != controller {
            bail!(InvalidData, "controller identity mismatch")
        }
        #[cfg(all(feature = "vpn", windows))]
        if let Some(vpn) = vpn
            && let Some(network) = vpn.network(endpoint.clone()).await?
            && let Some(address) = direct(&network).await?
        {
            return Ok(address);
        }
        let address = if let Some(address) = direct(&endpoint).await? {
            address
        } else {
            #[cfg(feature = "vpn")]
            {
                let vpn = vpn.ok_or(ErrorKind::NotConnected)?;
                let local = vpn
                    .prepare(settings, local, settings.config.vpn.clone())
                    .await
                    .map_err(|cause| {
                        error!(
                            Other,
                            "VPN setup for {controller}, \
                             direct endpoints {:?}: {cause}",
                            endpoint.addresses
                        )
                    })?;
                let remote = broker(
                    settings,
                    token,
                    controller,
                    Operation::Vpn,
                    &json!({
                        "operation":"prepare",
                        "config":settings.config.vpn
                    }),
                )
                .await?;
                broker(
                    settings,
                    token,
                    controller,
                    Operation::Vpn,
                    &json!({"operation":"connect","peer":local}),
                )
                .await?;
                let connection = vpn
                    .connect(settings, serde_json::from_value(remote)?)
                    .await?;
                let address = connection["address"]
                    .as_str()
                    .ok_or(ErrorKind::InvalidData)?
                    .into();
                let mut tunneled = endpoint.clone();
                tunneled.addresses = alloc::vec![address];
                let address = match self::tunneled(&tunneled).await? {
                    Some(address) => {
                        vpn.recover(settings, token, controller, true).await?;
                        address
                    }
                    None => vpn
                        .recover(settings, token, controller, false)
                        .await?
                        .ok_or(ErrorKind::NotConnected)?,
                };
                vpn.connected(settings, controller, Some(&address)).await;
                address
            }
            #[cfg(not(feature = "vpn"))]
            {
                return Err(ErrorKind::NotConnected.into());
            }
        };
        Ok(address)
    }
}

// 교시: "리소스에 대한 모든 접근은 로컬 컨트롤러를 통해야 한다."
pub async fn request(
    settings: &crate::Settings,
    token: &str,
    url: &str,
    method: &str,
    body: &[u8],
) -> Result<Value> {
    let authorization = format!("Bearer {token}");
    let response = crate::relay::exchange(
        settings,
        Request {
            method,
            url,
            headers: &[
                ("Authorization", &authorization),
                ("Content-Type", "application/json"),
            ],
            body,
        },
        None,
    )
    .await
    .inspect_err(|cause| {
        // 교시: "직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
        wasm_direct_core::tracing::warn!(
            "controller HTTP {method} {url}: {cause}"
        );
    })?;
    let value: Value = serde_json::from_slice(&response.body)?;
    if !(200..300).contains(&response.status) {
        bail!(
            Other,
            "{}",
            value["error"]
                .as_str()
                .unwrap_or("controller HTTP exchange failed")
        );
    }
    Ok(value)
}

// 교시: "이 릴레이는 VPN 홀펀칭 등에도 사용한다."
// Peer and VPN negotiation use the live controller session; resource data
// continues through the direct or punched native connection.
async fn broker(
    settings: &crate::Settings,
    token: &str,
    controller: &str,
    operation: Operation,
    body: &Value,
) -> Result<Value> {
    if !wasm_direct_console::control::valid_id(controller) {
        bail!(InvalidInput, "invalid controller identity")
    }
    let catalog = request(
        settings,
        token,
        &format!("{}{}", settings.config.console_origin, RELAY_PATH),
        "GET",
        &[],
    )
    .await?;
    let entries: Vec<wasm_direct_console::control::ControllerInfo> =
        serde_json::from_value(catalog)?;
    let entry = entries
        .into_iter()
        .find(|entry| entry.id == controller)
        .ok_or(ErrorKind::NotConnected)?;
    let (method, path) = operation.route();
    let url = format!(
        "{}{}/{machine}{path}",
        settings.config.console_origin,
        RELAY_PATH,
        machine = entry.machine,
    );
    let bytes = if method == "GET" {
        Vec::new()
    } else {
        serde_json::to_vec(body)?
    };
    request(settings, token, &url, method, &bytes).await
}

struct Deadline {
    at: u64,
}

impl Halt for Deadline {
    fn halted(&self) -> bool {
        false
    }

    fn halting(&self) -> Pin<Box<dyn Future<Output = ()> + '_>> {
        Box::pin(async move {
            loop {
                let remaining =
                    self.at.saturating_sub(crate::tool::now_ms().await);
                if remaining == 0 {
                    break;
                }
                if crate::time::sleep(Duration::from_millis(
                    remaining.min(DEADLINE_SLICE_MS),
                ))
                .await
                .is_err()
                {
                    break;
                }
            }
        })
    }
}

pub(crate) fn local_port(fd: RawFd) -> Result<u16> {
    #[cfg(unix)]
    {
        let mut address: libc::sockaddr_in = unsafe { core::mem::zeroed() };
        let mut length = core::mem::size_of_val(&address) as libc::socklen_t;
        // SAFETY: The open listener and the complete native address buffer live
        // through this call.
        if unsafe {
            libc::getsockname(fd, (&raw mut address).cast(), &mut length)
        } != 0
        {
            return Err(ErrorKind::AddrNotAvailable.into());
        }
        Ok(u16::from_be(address.sin_port))
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Networking::WinSock::{
            SOCKADDR_IN, getsockname,
        };
        let mut address: SOCKADDR_IN = unsafe { core::mem::zeroed() };
        let mut length = core::mem::size_of_val(&address) as i32;
        // SAFETY: The open listener and the complete native address buffer live
        // through this call.
        if unsafe {
            getsockname(fd as usize, (&raw mut address).cast(), &mut length)
        } != 0
        {
            return Err(ErrorKind::AddrNotAvailable.into());
        }
        Ok(u16::from_be(address.sin_port))
    }
}
