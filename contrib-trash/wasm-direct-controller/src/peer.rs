//! Controller endpoints carry remote resource data through native VPN peers.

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
    error::{ErrorKind, bail},
    fd::{AsRawFd, RawFd},
    futures::StreamExt,
    pipe::TypedTx,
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
    pub async fn bind() -> Result<(
        Self,
        impl Future<Output = Result<HttpServer<StaticHttpRouter>>> + 'static,
    )> {
        let mut random = [0; INSTANCE_BYTES];
        builtins::clock::fill_random(&mut random).await?;
        // 교시: "전용으로 만들어 작업을 비동기 제출+대기하는 식으로
        // 작업 큐를 구성해 처리해야 한다."
        // Bind supplies the advertised port; the HTTP task submits accept.
        let socket =
            builtins::socket::bind_tcp(([0, 0, 0, 0], 0).into()).await?;
        let port = local_port(socket.as_raw_fd())?;
        Ok((
            Self {
                instance: wasm_direct_fs::hex(&random),
                port,
            },
            async move {
                HttpServer::from_bound_socket(
                    socket,
                    LISTENER_BACKLOG,
                    StaticHttpRouter::default(),
                )
                .await
            },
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

// 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시 홀펀칭해
// 고성능 VPN 을 뚫어 사용하라고 했다."
// The retained tunnel endpoint serves its request while its listener accepts
// a connection within the accept window: a loaded peer answers within the
// tunnel deadline. Only a silent or closed listener negotiates afresh.
#[cfg(feature = "vpn")]
pub async fn established(endpoint: &Endpoint) -> Result<Option<String>> {
    let address = direct(endpoint).await?;
    if address.is_some() || !accepts(endpoint).await? {
        return Ok(address);
    }
    probe(endpoint, TUNNEL_TIMEOUT_MS).await
}

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
// The connect retires inside its own owner, which drains it after the
// accept window answers.
#[cfg(feature = "vpn")]
async fn accepts(endpoint: &Endpoint) -> Result<bool> {
    let Some(socket) = endpoint.addresses.iter().find_map(|address| {
        address
            .strip_prefix("http://")?
            .parse::<core::net::SocketAddrV4>()
            .ok()
    }) else {
        return Ok(false);
    };
    let reply = builtins::pipe::pipe2(crate::consts::TASK_COMPLETIONS).await?;
    crate::task::spawn_local(async move {
        accept_owner(socket, reply.tx).await;
    });
    let answer = crate::task::receive(&reply.rx).await;
    let closed = reply.rx.close().await;
    let answer = answer??;
    closed?;
    Ok(answer)
}

#[cfg(feature = "vpn")]
enum AcceptEvent {
    Connected(Result<bool>),
    Elapsed(Result<()>),
}

#[cfg(feature = "vpn")]
type AcceptWork = Pin<Box<dyn Future<Output = AcceptEvent>>>;

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
// 예외는 없다."
#[cfg(feature = "vpn")]
async fn accept_owner(
    socket: core::net::SocketAddrV4,
    reply: TypedTx<Result<bool>>,
) {
    let mut work = crate::task::Pending::<AcceptWork>::new();
    let connect = crate::task::run(async move {
        Ok(match builtins::socket::connect_tcp(socket.into()).await {
            Ok(stream) => stream.close().await.is_ok(),
            Err(_) => false,
        })
    });
    work.push(Box::pin(
        async move { AcceptEvent::Connected(connect.await) },
    ));
    work.push(Box::pin(async move {
        AcceptEvent::Elapsed(
            crate::time::sleep(Duration::from_millis(ACCEPT_TIMEOUT_MS)).await,
        )
    }));
    let mut reply = Some(reply);
    while let Some(event) = work.next().await {
        let answer = match event {
            AcceptEvent::Connected(answer) => answer,
            AcceptEvent::Elapsed(result) => result.map(|()| false),
        };
        if let Some(reply) = reply.take() {
            let _ = reply.send(answer).await;
            let _ = reply.close().await;
        }
    }
}

async fn probe(endpoint: &Endpoint, timeout: u64) -> Result<Option<String>> {
    if !wasm_direct_console::control::valid_id(&endpoint.instance)
        || endpoint.addresses.len() > MAX_ADDRESSES
    {
        return Err(ErrorKind::InvalidInput.into());
    }
    let reply = builtins::pipe::pipe2(crate::consts::TASK_COMPLETIONS).await?;
    let endpoint = endpoint.clone();
    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해
    // 처리해야 한다."
    // Selection has its own CQ. The core task remains scheduled until every
    // admitted probe retires, including connects that outlive selection.
    crate::task::spawn_local(async move {
        probe_owner(endpoint, timeout, reply.tx).await;
    });
    let answer = crate::task::receive(&reply.rx).await;
    let closed = reply.rx.close().await;
    let answer = answer??;
    closed?;
    Ok(answer)
}

enum ProbeEvent {
    Address(Result<Option<String>>),
    Elapsed(Result<()>),
}

type ProbeWork = Pin<Box<dyn Future<Output = ProbeEvent>>>;
type ProbeReply = TypedTx<Result<Option<String>>>;

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
// 예외는 없다."
// Publishing a usable endpoint does not cancel another operation's storage.
// The owner drains its original futures after closing the selection CQ.
async fn probe_owner(endpoint: Endpoint, timeout: u64, reply: ProbeReply) {
    let mut probes = crate::task::Pending::<ProbeWork>::new();
    let mut outstanding = 0usize;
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
        // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
        // Each probe retains its I/O and reports through its completion pipe.
        let work = crate::task::run(async move {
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
            Ok(match response {
                Ok(Some(response)) if response.status == 200 => {
                    serde_json::from_slice::<serde_json::Value>(&response.body)
                        .ok()
                        .and_then(|value| {
                            (value["controller"] == endpoint.controller
                                && value["instance"] == endpoint.instance)
                                .then_some(address)
                        })
                }
                _ => None,
            })
        });
        probes.push(Box::pin(async move { ProbeEvent::Address(work.await) }));
        outstanding += 1;
    }
    probes.push(Box::pin(async move {
        ProbeEvent::Elapsed(
            crate::time::sleep(Duration::from_millis(timeout)).await,
        )
    }));
    let mut reply = Some(reply);
    let mut failure = None;
    while let Some(result) = probes.next().await {
        if reply.is_none() {
            continue;
        }
        match result {
            ProbeEvent::Address(Ok(Some(address))) => {
                probe_reply(&mut reply, Ok(Some(address))).await;
            }
            // 교시: "모두 즉각 반응하고"
            // A peer resident names a fresh instance from its start, so the
            // retained endpoint of its predecessor answers without that
            // instance. The selection answers once every address probe has
            // answered, and the caller negotiates the successor at once.
            ProbeEvent::Address(answer) => {
                if let Err(cause) = answer {
                    failure = Some(cause);
                }
                outstanding -= 1;
                if outstanding == 0 {
                    let answer = failure.take().map_or(Ok(None), Err);
                    probe_reply(&mut reply, answer).await;
                }
            }
            ProbeEvent::Elapsed(result) => {
                let answer = match (failure.take(), result) {
                    (Some(cause), _) | (_, Err(cause)) => Err(cause),
                    (None, Ok(())) => Ok(None),
                };
                probe_reply(&mut reply, answer).await;
            }
        }
    }
}

async fn probe_reply(
    reply: &mut Option<ProbeReply>,
    answer: Result<Option<String>>,
) {
    if let Some(reply) = reply.take() {
        let _ = reply.send(answer).await;
        let _ = reply.close().await;
    }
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
        // 교시: "원격데스크톱, 파일 다운로드 등 고부하 기능은 VPN
        // 홀펀칭을 강제한다고 했을텐데? 홀펀칭 강제라는 말은 로컬에
        // 컨트롤러 없으면 사용불가인 것이다."
        // Remote resource connections always use the native VPN interface.
        // Its existing endpoint retains the established encrypted route.
        // 교시: "각 서브시스템은 반드시 cfg feature 로 gated 되어야 한다."
        #[cfg(feature = "vpn")]
        if let Some(vpn) = vpn
            && let Some(endpoint) = vpn.endpoint(controller).await
        {
            if let Some(address) = established(&endpoint).await? {
                vpn.recover(settings, token, controller, true).await?;
                vpn.connected(settings, controller, Some(&address)).await;
                return Ok(address);
            }
            vpn.connected(settings, controller, None).await;
        }
        // 교시: "애초에 모든 코드에 lock, mutex, rwlock, semaphore,
        // 공유자원이나 이와 비슷한 것을 구현할 수 없다."
        // The VPN owner supplies its completed endpoint. The broker publishes
        // only the peer identity and negotiation data.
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
        cfg_select! {
            feature = "vpn" => {
                let vpn = vpn.ok_or(ErrorKind::NotConnected)?;
                let local = vpn
                    .prepare(settings, local, settings.config.vpn.clone())
                    .await?;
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
                Ok(address)
            }
            not(feature = "vpn") => {
                let _ = (local, endpoint);
                Err(ErrorKind::NotConnected.into())
            }
        }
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
    request_stopping(settings, token, url, method, body, None, None)
        .await
        .inspect_err(|cause| {
            // 교시: "직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
            wasm_direct_core::tracing::warn!(
                "controller HTTP {method} {url}: {cause}"
            );
        })
}

// 교시: "느긋할 땐 자원을 절약하고 바쁠 땐 DPDK 가 되는"
// The caller's kept connection carries this request, so consecutive
// requests toward one peer cost one handshake.
pub(crate) async fn request_kept(
    settings: &crate::Settings,
    kept: &mut Option<wasm_direct_tls::Connection>,
    token: &str,
    url: &str,
    method: &str,
    body: &[u8],
) -> Result<Value> {
    request_stopping(settings, token, url, method, body, None, Some(kept))
        .await
        .inspect_err(|cause| {
            // 교시: "직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
            wasm_direct_core::tracing::warn!(
                "controller HTTP {method} {url}: {cause}"
            );
        })
}

// 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
// Discovery retains every request owner until its cancellation completes.
async fn request_stopping(
    settings: &crate::Settings,
    token: &str,
    url: &str,
    method: &str,
    body: &[u8],
    cancelled: Option<&crate::shutdown::Signal>,
    kept: Option<&mut Option<wasm_direct_tls::Connection>>,
) -> Result<Value> {
    // 교시: "token 관리는 Ops 의 영역" "이 릴레이는 VPN 홀펀칭
    // 등에도 사용한다."
    // The consumer account selects its opaque relay namespace while the
    // destination controller checks the request's independently issued bearer.
    let tail = url
        .strip_prefix(RELAY_ORIGIN)
        .and_then(|path| path.strip_prefix(RELAY_PATH));
    // 교시: "릴레이: 신원증명 및 다른 컨트롤러를 중계." The relay list and the
    // account-credential identity probe keep their public relay bearer; every
    // other peer call, forwarded or direct over the VPN, reaches the peer's
    // strong authentication and mints a real token.
    let peer_call = settings.subsystems.accounts()
        && tail.is_none_or(|suffix| {
            suffix.starts_with('/') && !suffix.ends_with(RELAY_IDENTITY)
        });
    // 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다.
    // 이 정보는 로컬 컨트롤러에 있다."
    // A peer call reaches the peer's strong authentication.
    // The stored refresh token mints a real access token the peer accepts;
    // the derivable account subject never becomes that peer authority.
    // 교시: "그 어떤 거부, 대기, 금지, 미지원, 권한부족 따위가 코드 수준에서
    // 존재할 수 없다."
    // A browser bearer serves the peer until its expiry; past it, the same
    // account mints a fresh token, so every peer receives a live bearer.
    let now = crate::tool::now_ms().await / 1000;
    let live = wasm_direct_console::oidc::claims(token).is_ok_and(|claims| {
        claims["exp"].as_u64().is_some_and(|expiry| expiry > now)
    });
    let bearer = if peer_call && !live {
        let account = wasm_direct_console::oidc::account_hint(token)
            .unwrap_or_else(|_| token.to_string());
        minted_bearer(settings, &account).await?
    } else {
        token.to_string()
    };
    let authorization = format!("Bearer {bearer}");
    let namespace = if settings.subsystems.accounts()
        && tail
            .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with('/'))
    {
        // 교시: "token 관리는 Ops 의 영역으로, 릴레이 서버는 token 값을
        // 마치 Map<token, Map<key, V>> 에서의 token 취급할 뿐이다."
        // "상대방이 나와 같은 버전을 사용하고 있으므로 호환성을 챙겨야 할
        // 이유가 전혀 없음을 항상 가정한다."
        // The federated access token and the stored account credential name
        // the same relay namespace. A JWT yields its account hint; the account
        // credential already is that namespace.
        let account = wasm_direct_console::oidc::account_hint(&bearer)
            .unwrap_or_else(|_| token.to_string());
        Some(format!("Bearer {account}"))
    } else {
        None
    };
    let mut headers = alloc::vec![
        (
            "Authorization",
            namespace.as_deref().unwrap_or(&authorization)
        ),
        ("Content-Type", "application/json"),
    ];
    if namespace.is_some() {
        headers.push((crate::relay::CONTROLLER_AUTHORIZATION, &authorization));
    }
    let request = Request {
        method,
        url,
        headers: &headers,
        body,
    };
    let response = match kept {
        Some(kept) => {
            crate::relay::exchange_kept(settings, kept, request).await?
        }
        None => {
            crate::relay::exchange_stopping(settings, request, cancelled)
                .await?
        }
    };
    let value: Value = serde_json::from_slice(&response.body)?;
    if !(200..300).contains(&response.status) {
        bail!(
            ConnectionAborted,
            "{}",
            value["error"]
                .as_str()
                .unwrap_or("controller HTTP exchange failed")
        );
    }
    Ok(value)
}

// 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다.
// 이 정보는 로컬 컨트롤러에 있다."
// The local account link holds the console sign-in refresh token. Each peer
// call mints a Keycloak access token from it, which the peer accepts with
// the realm keys. An account without a live refresh token answers its caller
// with the mint cause at once, so every peer receives real tokens alone.
cfg_select! {
    feature = "accounts" => {
        async fn minted_bearer(
            settings: &crate::Settings,
            token: &str,
        ) -> Result<String> {
            mint(settings, token)
                .await?
                .ok_or_else(|| ErrorKind::PermissionDenied.into())
        }
    }
    _ => {
        async fn minted_bearer(
            _settings: &crate::Settings,
            token: &str,
        ) -> Result<String> {
            Ok(token.to_string())
        }
    }
}

// 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
// The stored refresh token mints one access token through eDMA HTTP. Keycloak
// rotates the refresh token, so the rotated value returns to the account link.
#[cfg(feature = "accounts")]
async fn mint(
    settings: &crate::Settings,
    account: &str,
) -> Result<Option<String>> {
    let Some(preferences) = settings.preferences.as_ref() else {
        return Ok(None);
    };
    let subject = account.to_string();
    let Some((provider_id, refresh)) = preferences
        .read(move |state| {
            Ok(state.federation.links.iter().find_map(|link| {
                (link.user.sub == subject)
                    .then(|| link.refresh.clone())
                    .flatten()
                    .map(|refresh| (link.provider_id.clone(), refresh))
            }))
        })
        .await?
    else {
        return Ok(None);
    };
    let selector = provider_id.clone();
    let Some(provider) = preferences
        .read(move |state| {
            Ok(state
                .federation
                .providers
                .iter()
                .find(|provider| provider.provider_id == selector)
                .cloned())
        })
        .await?
    else {
        return Ok(None);
    };
    let input = json!({"refresh_token":refresh,"subject":account});
    let tokens = wasm_direct_console::oidc::refresh(&provider, &input).await?;
    if let Some(rotated) = tokens["refresh_token"].as_str()
        && rotated != refresh
    {
        let rotated = rotated.to_string();
        let account = account.to_string();
        preferences
            .change(move |state| {
                // 교시: "JSON 설정 파일은 4KiB 를 초과할 수 없다."
                // The rotated token returns to the one link that held it.
                if let Some(link) =
                    state.federation.links.iter_mut().find(|link| {
                        link.provider_id == provider_id
                            && link.user.sub == account
                    })
                {
                    link.refresh = Some(rotated);
                }
                Ok(())
            })
            .await?;
    }
    Ok(tokens["access_token"].as_str().map(str::to_string))
}

// 교시: "이 릴레이는 VPN 홀펀칭 등에도 사용한다."
// Peer and VPN negotiation use the live controller session; resource data
// continues through the native VPN connection.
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
    let entries = discover(settings, token, Some(controller)).await?;
    let entry = entries
        .into_iter()
        .find(|entry| entry.id == controller)
        .ok_or(ErrorKind::NotConnected)?;
    let (method, path) = operation.route();
    let url = format!(
        "{}{}/{machine}{path}",
        RELAY_ORIGIN,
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

// 교시: "https://relay.mobilex.kr/remote GET 으로 현재 사용자의 token 과
// 일치하는 key 목록을 조회한 다음, 그 중 하나를 활용하고"
pub(crate) async fn controllers(
    settings: &crate::Settings,
    token: &str,
) -> Result<Vec<wasm_direct_console::control::ControllerInfo>> {
    discover(settings, token, None).await
}

// 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든
// 제어가 즉각 가능하게 한다."
// Each registration owns its exchange. A selected live peer retires other
// discovery requests without inheriting their remote controller's lifetime.
async fn discover(
    settings: &crate::Settings,
    token: &str,
    selected: Option<&str>,
) -> Result<Vec<wasm_direct_console::control::ControllerInfo>> {
    let value = request(
        settings,
        token,
        &format!("{RELAY_ORIGIN}{RELAY_PATH}"),
        "GET",
        &[],
    )
    .await?;
    let keys: Vec<String> = serde_json::from_value(value)?;
    let (cancelled, owner) = crate::shutdown::Signal::open().await?;
    let mut pending = crate::task::Pending::new();
    for key in keys {
        let settings = settings.clone();
        let token = token.to_owned();
        let cancelled = cancelled.clone();
        pending.push(crate::task::run(async move {
            let address =
                format!("{RELAY_ORIGIN}{RELAY_PATH}/{key}{RELAY_IDENTITY}");
            let value = request_stopping(
                &settings,
                &token,
                &address,
                "GET",
                &[],
                Some(&cancelled),
                None,
            )
            .await?;
            Ok(serde_json::from_value::<
                wasm_direct_console::control::ControllerInfo,
            >(value)?)
        }));
    }
    let mut entries = Vec::new();
    let mut selected_ready = false;
    let mut failure = None;
    let mut retired = Ok(());
    while let Some(entry) = pending.next().await {
        match entry {
            Ok(entry) if selected.is_none_or(|id| id == entry.id) => {
                entries.push(entry);
                if selected.is_some() && !selected_ready {
                    selected_ready = true;
                    retired = cancelled.request().await.map(|_| ());
                }
            }
            Ok(_) => {}
            Err(cause) if !selected_ready => {
                // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
                wasm_direct_core::tracing::warn!(
                    "controller discovery: {cause}"
                );
                failure = Some(cause);
            }
            Err(_) => {}
        }
    }
    let closed = cancelled.close().await;
    let joined = owner.busy_join().await;
    retired.and(closed).and(joined)?;
    if entries.is_empty()
        && let Some(cause) = failure
    {
        return Err(cause);
    }
    Ok(entries)
}

pub(crate) struct Deadline {
    pub(crate) at: u64,
}

impl Halt for Deadline {
    fn halted(&self) -> bool {
        false
    }

    fn halting(&self) -> Pin<Box<dyn Future<Output = ()> + '_>> {
        Box::pin(async move {
            // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
            // Each slice doubles the one before it: a request that waits on
            // its peer wakes a few times across its deadline, and the slice
            // a finished request leaves behind stays within the time that
            // request ran.
            let mut span = DEADLINE_SLICE_MS;
            loop {
                let remaining =
                    self.at.saturating_sub(crate::tool::now_ms().await);
                if remaining == 0 {
                    break;
                }
                if crate::time::sleep(Duration::from_millis(
                    remaining.min(span),
                ))
                .await
                .is_err()
                {
                    break;
                }
                span = span.saturating_mul(2);
            }
        })
    }
}

pub(crate) fn local_port(fd: RawFd) -> Result<u16> {
    cfg_select! {
        unix => {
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
        windows => {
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
}
