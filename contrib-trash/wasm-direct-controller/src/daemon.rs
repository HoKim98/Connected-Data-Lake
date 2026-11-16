//! Loopback HTTP hook service and periodic discovery on one local core runtime.
mod catalog;
mod consts;
#[cfg(all(windows, feature = "lifecycle"))]
pub(crate) mod dispatch;
#[cfg(feature = "lifecycle")]
mod engine;
mod enrollments;
#[cfg(feature = "lifecycle")]
mod handoff;
#[cfg(feature = "filesystem")]
mod mounts;
mod requests;
mod wake;
mod workspace;
#[cfg(feature = "inventory")]
use crate::discovery;
#[cfg(feature = "filesystem")]
use crate::mount;
#[cfg(feature = "relay")]
use crate::task::LocalJoinHandle;
use crate::task::spawn_local;
use crate::{
    Settings, driver,
    ledger::{Ledger, shared_path},
    platform::native_path,
    relay,
};
#[cfg(feature = "relay")]
use alloc::collections::BTreeMap;
use alloc::{
    format,
    rc::Rc,
    string::{String, ToString},
    vec::Vec,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use core::time::Duration;
use serde_json::{Value, json};
#[cfg(feature = "relay")]
use wasm_direct_console::control::{CommandState, Outcome, Report, Snapshot};
use wasm_direct_console::{
    Document, auth, control::Operation, model::Resource, storage,
};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    futures::{self, FutureExt},
    result::Result,
};
use wasm_direct_http::{
    HttpHandle, HttpResponse, HttpRoutePattern, HttpServer, StaticHttpRouter,
};

// 교시: "직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
// Every close stage reaches the shutdown owner, so the stop deadline names
// the stage that holds the stop.
macro_rules! phase {
    ($signal:expr, $stage:literal) => {{
        #[cfg(any(all(feature = "host", unix), windows))]
        $signal.reach($stage).await;
        #[cfg(feature = "lifecycle-trace")]
        {
            use wasm_direct_core::primitive::U64Primitive;
            let bytes = concat!("controller close: ", $stage, "\n").as_bytes();
            let _ =
                builtins::pipe::write(bytes, 2, bytes.len().to_u64(), false)
                    .await;
        }
    }};
}

// 교시: "로컬 컨트롤러의 무중단 롤아웃이 가능해야 한다."
macro_rules! admits {
    ($plan:ident, $action:ident, $condition:expr) => {{ $condition }};
}

// 교시: "이때 버전값은 당연하겠지만 콘솔에 하드코딩해선 안 된다."
// The active package supplies the displayed release after automatic admission.
fn release_version(release: &Value) -> Value {
    release["implementationPackageVersion"]
        .as_str()
        .and_then(|package| package.split('_').nth(1))
        .map_or_else(|| release["version"].clone(), Value::from)
}

struct State {
    settings: Settings,
    #[cfg(feature = "accounts")]
    accounts: Option<crate::accounts::Accounts>,
    peer: Option<crate::peer::Listener>,
    peers: crate::peer::Connections,
    #[cfg(feature = "vpn")]
    vpn: Option<crate::vpn::Sessions>,
    #[cfg(all(any(target_os = "linux", windows), feature = "routing"))]
    routing: Option<crate::routing::Owner>,
    ledger: crate::ledger::Owner,
    #[cfg(feature = "relay")]
    tunnels: Option<relay::tunnel::Tunnels>,
    #[cfg(feature = "filesystem")]
    files: Option<crate::filesystem::Sessions>,
    #[cfg(feature = "desktop")]
    desktops: Option<crate::desktop::Sessions>,
    #[cfg(feature = "desktop")]
    desktop_http: Option<crate::desktop::http::Sessions>,
    #[cfg(feature = "modec")]
    channels: Option<crate::modec::Sessions>,
    #[cfg(any(target_os = "linux", windows))]
    #[cfg(feature = "desktop")]
    exports: Option<crate::desktop::export::Exports>,
    #[cfg(feature = "filesystem")]
    mounts: Option<mounts::Mounts>,
    identity: relay::Identity,
    #[cfg(feature = "relay")]
    reporting: Option<relay::Progress>,
    #[cfg(feature = "inventory")]
    telemetry: Option<crate::telemetry::Sampler>,
    #[cfg(feature = "inventory")]
    scanner: Option<discovery::Scanner>,
    catalog: catalog::Catalog,
    workspace: workspace::Workspace,
    #[cfg(feature = "lifecycle")]
    updates: Option<crate::update::Updates>,
    enrollments: enrollments::Enrollments,
    requests: requests::Requests,
    wake: wake::Wake,
    #[cfg(feature = "lifecycle-trace")]
    routes: core::cell::RefCell<(u64, BTreeMap<u64, String>)>,
}

impl State {
    // 교시: "명시적으로 특정 서브시스템만 활성화하는 방식"
    async fn reporting(&self) -> Result<Value> {
        cfg_select! {
            feature = "relay" => match &self.reporting {
                Some(reporting) => {
                    Ok(serde_json::to_value(reporting.snapshot().await?)?)
                }
                None => Ok(Value::Null),
            },
            _ => Ok(Value::Null),
        }
    }

    #[cfg(feature = "inventory")]
    async fn sample(&self) -> Result<wasm_direct_console::telemetry::Sample> {
        // 교시: "wasm-direct-core task spawn + pipe2 로"
        let desktop_sessions = cfg_select! {
            feature = "desktop" => match &self.desktops {
                Some(sessions) => sessions.count().await?,
                None => 0,
            },
            _ => 0,
        };
        self.telemetry
            .as_ref()
            .ok_or(ErrorKind::NotFound)?
            .sample(&self.settings, desktop_sessions)
            .await
    }

    #[cfg(feature = "filesystem")]
    fn files(&self) -> Result<&crate::filesystem::Sessions> {
        self.files
            .as_ref()
            .ok_or_else(|| ErrorKind::NotFound.into())
    }

    #[cfg(feature = "desktop")]
    fn desktops(&self) -> Result<&crate::desktop::Sessions> {
        self.desktops
            .as_ref()
            .ok_or_else(|| ErrorKind::NotFound.into())
    }

    #[cfg(feature = "desktop")]
    fn desktop_http(&self) -> Result<&crate::desktop::http::Sessions> {
        self.desktop_http
            .as_ref()
            .ok_or_else(|| ErrorKind::NotFound.into())
    }

    #[cfg(feature = "modec")]
    fn channels(&self) -> Result<&crate::modec::Sessions> {
        self.channels
            .as_ref()
            .ok_or_else(|| ErrorKind::NotFound.into())
    }

    // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
    async fn publish_drivers(
        &self,
        drivers: &[wasm_direct_console::config::Driver],
    ) -> Result<()> {
        self.catalog.publish(drivers.to_vec()).await
    }

    async fn request(
        self: &Rc<Self>,
        path: String,
        method: String,
        token: String,
        body: Vec<u8>,
        local: bool,
    ) -> Result<Vec<u8>> {
        // 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든 제어가
        // 즉각 가능하게 한다."
        #[cfg(feature = "lifecycle")]
        if method == "POST" && path == handoff::PATH {
            // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해
            // 처리해야 한다."
            // A stopping resident resumes the browser toward its successor
            // before any account owner answers.
            if self.settings.shutdown.stopped().await? {
                return Ok(handoff::Reply::Resume.into_bytes());
            }
            let user = self.principal(&token, local).await?;
            let request: handoff::Request = serde_json::from_slice(&body)?;
            let key = request.key(&user.sub)?;
            let reply =
                match self.requests.browser(key, token, request, local).await {
                    Ok(reply) => reply,
                    Err(error) => {
                        if self.settings.shutdown.stopped().await? {
                            handoff::Reply::Resume
                        } else {
                            return Err(error);
                        }
                    }
                };
            return Ok(reply.into_bytes());
        }
        if crate::task::observe(
            self.settings.diagnostics.as_ref(),
            consts::REQUEST_ADMISSION,
            self.settings.shutdown.stopped(),
        )
        .await?
        {
            return Err(ErrorKind::Interrupted.into());
        }
        crate::task::observe(
            self.settings.diagnostics.as_ref(),
            consts::REQUEST_OWNER,
            self.requests.execute(requests::Operation::Local {
                path,
                method,
                token,
                body,
                local,
            }),
        )
        .await
    }

    async fn remote_request(
        &self,
        user: &wasm_direct_console::User,
        id: &str,
        path: &str,
        method: &str,
        body: &[u8],
    ) -> Result<Value> {
        if self.settings.shutdown.stopped().await? {
            return Err(ErrorKind::Interrupted.into());
        }
        let key = serde_json::to_string(&(&user.sub, id))?;
        self.requests
            .remote(
                key,
                requests::Remote {
                    user: user.clone(),
                    path: path.into(),
                    method: method.into(),
                    body: body.into(),
                },
            )
            .await
    }

    async fn authenticate(
        &self,
        token: &str,
    ) -> Result<wasm_direct_console::User> {
        #[cfg(feature = "accounts")]
        if let Some(accounts) = &self.accounts {
            // 교시: "VINE Keycloak 은 우리 측 써드파티 계정 관리 시스템의
            // 일종일 뿐인 것이 된다."
            return accounts
                .authenticate(token)
                .await?
                .ok_or_else(|| ErrorKind::PermissionDenied.into());
        }
        auth::authenticate(&self.settings.config, token).await
    }

    // 교시: "사용자는 console.mobilex.kr 링크로 접속해서는 로그인할 수
    // 없고, 로그인 기능 자체가 없어야 한다. 오직 로컬 컨트롤러 제어만
    // 가능하다."
    async fn principal(
        &self,
        token: &str,
        local: bool,
    ) -> Result<wasm_direct_console::User> {
        #[cfg(feature = "accounts")]
        if local && token.is_empty() && self.accounts.is_some() {
            if let Some(user) = crate::task::observe(
                self.settings.diagnostics.as_ref(),
                "account ledger owner",
                self.ledger.read(|ledger| Ok(ledger.active.clone())),
            )
            .await?
            {
                return Ok(user);
            }
            let info = self.identity.info().await;
            return Ok(wasm_direct_console::User {
                sub: wasm_direct_console::identity::hardware(
                    "local-account",
                    &[&info.machine],
                ),
                username: info.name.clone(),
                name: info.name,
                email: String::new(),
            });
        }
        let _ = local;
        self.authenticate(token).await
    }

    // 교시: "당연하겠지만, 유효한 사용자 검증은 각 로컬 컨트롤러에서 한다."
    #[cfg(feature = "accounts")]
    async fn stream_authentication(
        &self,
        local: bool,
    ) -> Result<Option<crate::accounts::Authentication>> {
        let Some(accounts) = &self.accounts else {
            return Ok(None);
        };
        Ok(Some(crate::accounts::Authentication {
            accounts: accounts.clone(),
            local: if local {
                Some(self.principal("", true).await?)
            } else {
                None
            },
        }))
    }

    #[cfg(all(windows, feature = "lifecycle"))]
    async fn dispatch(
        self: &Rc<Self>,
        path: &str,
        method: &str,
        token: &str,
        body: &[u8],
        local: bool,
    ) -> Result<Value> {
        dispatch::execute(self, path, method, token, body, local).await
    }

    // 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
    // Resource documents remain serialized while crossing resident owners.
    async fn dispatch_bytes(
        self: &Rc<Self>,
        path: &str,
        method: &str,
        token: &str,
        body: &[u8],
        local: bool,
    ) -> Result<Vec<u8>> {
        cfg_select! {
            all(windows, feature = "lifecycle") => {
                dispatch::execute_bytes(self, path, method, token, body, local)
                    .await
            }
            _ => Ok(serde_json::to_vec(
                &self.dispatch(path, method, token, body, local).await?,
            )?),
        }
    }

    #[cfg(not(all(windows, feature = "lifecycle")))]
    async fn dispatch(
        self: &Rc<Self>,
        path: &str,
        method: &str,
        token: &str,
        body: &[u8],
        local: bool,
    ) -> Result<Value> {
        // 교시: "릴레이: 신원증명 및 다른 컨트롤러를 중계."
        // "상대방이 나와 같은 버전을 사용하고 있으므로 호환성을 챙겨야 할
        // 이유가 전혀 없음을 항상 가정한다."
        // The generic relay forwards this identity probe only inside the
        // account's token bucket, so a relay-registered account credential
        // names the caller. A federated access token carries no registered
        // account here and continues through the account owner below.
        #[cfg(feature = "relay")]
        if method == "GET"
            && path == crate::relay::tunnel::consts::IDENTITY_PATH
        {
            let subject = token.to_string();
            let registered = self
                .ledger
                .read(move |ledger| Ok(ledger.relay_registered(&subject)))
                .await?;
            if registered {
                return Ok(serde_json::to_value(self.identity.info().await)?);
            }
        }
        let user = self.principal(token, local).await?;
        // 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
        // 서브시스템이기도 하다."
        #[cfg(all(target_os = "linux", feature = "routing"))]
        if path == crate::routing::consts::PATH {
            return self
                .routing
                .as_ref()
                .ok_or(ErrorKind::NotFound)?
                .request(method, body)
                .await;
        }
        #[cfg(feature = "accounts")]
        if path == crate::accounts::PATH
            || path.starts_with(crate::accounts::PREFIX)
        {
            return self
                .accounts
                .as_ref()
                .ok_or(ErrorKind::NotFound)?
                .request(local, &user, path, method, body)
                .await;
        }
        #[cfg(feature = "accounts")]
        if self.accounts.is_some() && path == "/v1/login" {
            if method == "POST" {
                let owner = user.clone();
                let discover = self
                    .ledger
                    .change(move |ledger| {
                        let changed = ledger.activate(&owner);
                        let discover =
                            ledger.document(&owner).resources.is_empty();
                        Ok((discover, changed))
                    })
                    .await?;
                #[cfg(feature = "relay")]
                if !token.is_empty()
                    && let Some(tunnels) = &self.tunnels
                {
                    tunnels.bind(user.clone(), token.into()).await?;
                }
                self.enrollments
                    .begin(user.clone(), token.into(), discover)
                    .await?;
                self.wake.notify().await?;
            } else if method != "GET" {
                return Err(ErrorKind::NotFound.into());
            }
            let document = self.ledger.document(&user).await?;
            let subject = user.sub.clone();
            let registered = self
                .ledger
                .read(move |ledger| Ok(ledger.relay_registered(&subject)))
                .await?;
            return Ok(json!({"user":user,"document":document,
                "controllerId":self.identity.id,"local":local,"remoteRegistered":registered}));
        }
        // 교시: "당연하겠지만, 유효한 사용자 검증은 각 로컬 컨트롤러에서 한다."
        #[cfg(feature = "relay")]
        if method == "GET"
            && path == crate::relay::tunnel::consts::IDENTITY_PATH
        {
            let subject = user.sub.clone();
            let registered = self
                .ledger
                .read(move |ledger| Ok(ledger.relay_registered(&subject)))
                .await?;
            if !registered {
                return Err(ErrorKind::NotFound.into());
            }
            return Ok(serde_json::to_value(self.identity.info().await)?);
        }
        #[cfg(any(target_os = "linux", windows))]
        #[cfg(feature = "desktop")]
        if method == "POST" && path == "/v1/files/drag" {
            let document = self.ledger.document(&user).await?;
            return self
                .exports
                .as_ref()
                .ok_or(ErrorKind::NotFound)?
                .copy(
                    &user,
                    &document,
                    &self.identity.id,
                    token,
                    serde_json::from_slice(body)?,
                )
                .await;
        }
        if method == "GET" && path == "/v1/login" {
            return self.enrollments.read(user.sub.clone()).await;
        }
        if method == "POST" && path == "/v1/login" {
            let owner = user.clone();
            let discover = self
                .ledger
                .change(move |ledger| {
                    let activated = ledger.activate(&owner);
                    let discover = ledger.document(&owner).resources.is_empty();
                    Ok((discover, activated))
                })
                .await?;
            // 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에
            // 등록된다. 이 정보는 로컬 컨트롤러에 있다."
            #[cfg(feature = "relay")]
            if let Some(tunnels) = &self.tunnels {
                tunnels.bind(user.clone(), token.into()).await?;
            }
            self.wake.notify().await?;
            self.enrollments
                .begin(user.clone(), token.to_string(), discover)
                .await?;
            // 교시: "모두 즉각 반응하고, 모든 창이 즉시 띄워지고"
            let owner = user.clone();
            let (document, linked) = self
                .ledger
                .read(move |ledger| {
                    Ok((
                        ledger.document(&owner).clone(),
                        ledger.cloud_links.contains_key(&owner.sub),
                    ))
                })
                .await?;
            return Ok(json!({"user":user,"document":document,
                "controllerId":self.identity.id,
                "remoteRegistered":linked,
                "completion":"/v1/login"}));
        }
        if method == "POST" && path == "/v1/logout" {
            let owner = user.sub.clone();
            self.ledger
                .change(move |ledger| {
                    let changed = ledger
                        .active
                        .as_ref()
                        .is_some_and(|active| active.sub == owner);
                    if changed {
                        ledger.active = None;
                    }
                    Ok(((), changed))
                })
                .await?;
            return Ok(json!({"ok":true}));
        }
        // 교시: "로컬이든 원격이든 리소스에 대한 모든 접근은 로컬
        // 컨트롤러를 통해야 한다."
        // Local account control retains the authenticated account bearer
        // through the native request boundary and remote controller checks.
        let credential =
            match self.workspace.credential(&user.sub, token).await? {
                // 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의
                // 모든 제어가 즉각 가능하게 한다."
                // A local console request without a browser session reaches
                // remote controllers through the account's relay binding.
                #[cfg(feature = "relay")]
                None if local && token.is_empty() => {
                    let subject = user.sub.clone();
                    self.settings
                        .preferences
                        .as_ref()
                        .ok_or(ErrorKind::NotConnected)?
                        .read(move |state| {
                            Ok(state
                                .accounts
                                .get(&subject)
                                .map(|account| account.relay.clone())
                                .filter(|relay| !relay.is_empty()))
                        })
                        .await?
                }
                credential => credential,
            };
        let token = if local && token.is_empty() {
            credential.as_deref().unwrap_or(token)
        } else {
            token
        };
        self.execute(&user, path, method, Some(token), body).await
    }

    async fn configured(
        &self,
        _token: Option<&str>,
        refresh: bool,
    ) -> Result<Settings> {
        // 교시: "모든 기능이 바로 수행되고"
        let mut settings = self.settings.clone();
        // 교시: "Windows 에서 자동 업데이트를 위한 dll 파일은 최대 1개까지
        // 데이터 공간 점유를 허가한며" "즉 컨트롤러 dll"
        // The release owner publishes the installed package and its driver
        // catalog together, so native libraries stay inside that package.
        #[cfg(all(windows, feature = "lifecycle"))]
        if let Some(updates) = &self.updates {
            let release = updates.read().await?;
            settings.config.drivers = release.drivers;
            if let (Some(package), Some(installation)) = (
                release.staged_package_version,
                settings.config.controller_installation.as_mut(),
            ) {
                installation.bin =
                    crate::platform::package::Package::staged(&package)?
                        .to_string();
            }
            settings.config.validate()?;
            return Ok(settings);
        }
        settings.config.drivers = self.catalog.read().await?.drivers;
        // 교시: "필요 시 드라이버를 자동으로 다운로드 및 업데이트한다."
        if refresh || settings.config.drivers.is_empty() {
            settings = driver::refresh(&settings).await?;
            self.publish_drivers(&settings.config.drivers).await?;
        }
        settings.config.validate()?;
        Ok(settings)
    }

    // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로
    // 컨트롤러를 무중단 배포하라. 무중단 배포에는 마운트나 VPN, 원격 접속 등
    // 일체 연결이 끊기지 않게 하는 것을 포함한다."
    // The resident this process succeeds handed over its mount sessions and
    // running drivers. Each driver reconnects with its original credentials.
    #[cfg(all(
        any(windows, target_os = "linux", target_os = "macos"),
        feature = "lifecycle",
        feature = "filesystem"
    ))]
    async fn adopt(&self, adoption: &str) -> Result<Vec<String>> {
        let mounts::Adoption {
            sessions,
            mounts,
            #[cfg(feature = "vpn")]
            vpn,
            #[cfg(all(
                any(target_os = "linux", target_os = "macos", windows),
                feature = "vpn"
            ))]
            tunnel,
        } = serde_json::from_str(adoption)?;
        #[cfg(not(feature = "vpn"))]
        let vpn = Vec::new();
        let mut result = Ok(());
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
        // 않게 하는 것을 포함한다."
        // The handed tunnel serves before any peer connects again, so every
        // kernel peer session keeps carrying traffic through the handover,
        // and a Windows adapter or macOS utun serves its handed peers on the
        // same port.
        let settings = self.configured(None, false).await?;
        #[cfg(all(
            any(target_os = "linux", target_os = "macos", windows),
            feature = "vpn"
        ))]
        if let (Some(handoff), Some(owner)) = (tunnel, &self.vpn)
            && let Err(error) = owner.adopt(settings.clone(), handoff).await
            && let Some(diagnostics) = &self.settings.diagnostics
        {
            let _ = diagnostics
                .write(
                    crate::platform::DiagnosticLevel::Error,
                    format_args!("controller adoption tunnel: {error}"),
                )
                .await;
        }
        for adopted in sessions {
            // 교시: "인지가능한 모든 리소스를 등록해야 하므로"
            // The handed session names its source resource. A volume query
            // here would wait on the handed volume, whose driver waits for
            // this resident to serve.
            if let Some(resource) = adopted.resource().cloned() {
                let owner = adopted.owner().clone();
                self.ledger
                    .update(move |ledger| {
                        ledger
                            .document(&owner)
                            .resources
                            .entry(resource.id.clone())
                            .or_insert(resource);
                        Ok(())
                    })
                    .await?;
            }
            let document = self.ledger.document(adopted.owner()).await?;
            // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
            // Each handed session names its source in the lifecycle log.
            let location = adopted.location().to_string();
            let adopted =
                self.files()?.adopt(&settings, document, adopted).await;
            if let Err(error) = &adopted
                && let Some(diagnostics) = &self.settings.diagnostics
            {
                let _ = diagnostics
                    .write(
                        crate::platform::DiagnosticLevel::Error,
                        format_args!("controller adoption {location}: {error}"),
                    )
                    .await;
            }
            result = result.and(adopted.map(|_| ()));
        }
        let adopted = match &self.mounts {
            Some(owner) => owner.adopt(mounts).await,
            None => Ok(()),
        };
        result.and(adopted).map(|_| vpn)
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    // Each handed tunnel peer connects again through the active account's
    // binding, the same path a console request to that peer takes.
    #[cfg(all(
        any(windows, target_os = "linux", target_os = "macos"),
        feature = "lifecycle",
        feature = "vpn",
        feature = "relay"
    ))]
    async fn reconnect(&self, peers: Vec<String>) -> Result<()> {
        let Some((user, token)) = self
            .ledger
            .read(|ledger| {
                Ok(ledger.active.clone().and_then(|user| {
                    let token =
                        ledger.relay_bindings.get(&user.sub).cloned()?;
                    Some((user, token))
                }))
            })
            .await?
        else {
            return Ok(());
        };
        // 교시: "하나의 계정이 그 자체로 하나의 클러스터가 되는 것이다."
        // Every live controller of the account joins the tunnel when this
        // resident starts, so a start without a handover reaches each peer.
        let mut peers = peers;
        let settings = self.configured(Some(&token), false).await?;
        if let Ok(catalog) = crate::peer::controllers(&settings, &token).await {
            // A handed peer that the live catalog no longer lists has left
            // the account, and a peer in its own handover joins this tunnel
            // from its successor's start.
            peers.retain(|peer| catalog.iter().any(|info| info.id == *peer));
            for info in catalog {
                if info.id != self.identity.id && !peers.contains(&info.id) {
                    peers.push(info.id);
                }
            }
        }
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
        // 끊기지 않게 하는 것을 포함한다."
        // A peer that answers during its own handover connects on a later
        // round, and its tunnel route returns with that connection. The rounds
        // end within the first minutes of this resident, so a later stop
        // proceeds at once; a peer still apart connects on its next call.
        let mut round = 0;
        while !peers.is_empty() && round < crate::consts::HANDOFF_ROUNDS {
            if round > 0 {
                if self.settings.shutdown.stopped().await? {
                    break;
                }
                crate::time::sleep(Duration::from_secs(
                    crate::consts::HANDOFF_RETRY_SECONDS,
                ))
                .await?;
            }
            // 교시: "모두 즉각 반응하고"
            // Every peer of a round negotiates at once, so the round lasts
            // as long as its slowest peer and each route returns with its own
            // answer.
            let user = &user;
            let token = &token;
            let connect = |controller: String| async move {
                let result =
                    self.peer_address(user, Some(token), &controller).await;
                (controller, result)
            };
            let mut connections = crate::task::Pending::new();
            for controller in peers {
                connections.push(connect(controller));
            }
            let mut pending = Vec::new();
            while let Some((controller, result)) =
                futures::StreamExt::next(&mut connections).await
            {
                // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
                // Each handed peer names itself once in the lifecycle log.
                if let Err(error) = result {
                    if round == 0
                        && let Some(diagnostics) = &self.settings.diagnostics
                    {
                        let _ = diagnostics
                            .write(
                                crate::platform::DiagnosticLevel::Error,
                                format_args!(
                                    "controller VPN handoff {controller}: {error}"
                                ),
                            )
                            .await;
                    }
                    pending.push(controller);
                }
            }
            peers = pending;
            round += 1;
        }
        Ok(())
    }

    // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로
    // 컨트롤러를 무중단 배포하라. 무중단 배포에는 마운트나 VPN, 원격 접속 등
    // 일체 연결이 끊기지 않게 하는 것을 포함한다."
    // Each owned mount queue drains and leaves this resident, every driver
    // keeps its volume, and the successor started from the staged package
    // adopts both. The console streams reconnect to it by themselves.
    #[cfg(all(
        any(windows, target_os = "linux", target_os = "macos"),
        feature = "lifecycle"
    ))]
    async fn succeed(&self, program: &str) -> Result<()> {
        let subsystems: Vec<String> = serde_json::from_value(
            serde_json::to_value(&self.settings.subsystems)?,
        )?;
        let mut arguments = alloc::vec![format!(
            "{}={}",
            crate::consts::ARGUMENT_SUBSYSTEMS,
            subsystems.join(",")
        )];
        // 교시: "설치는 winget, deb, yum 등 패키징 방식만 허용한다."
        // The packaged service names its configuration and state; the
        // successor serves the same pair.
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        arguments.extend([
            format!(
                "{}={}",
                crate::consts::ARGUMENT_CONFIG,
                self.settings.config_path.to_string()
            ),
            format!(
                "{}={}",
                crate::consts::ARGUMENT_STATE,
                &**self.settings.state
            ),
        ]);
        let mut result = Ok(());
        #[cfg(all(
            target_os = "linux",
            feature = "filesystem",
            feature = "vpn"
        ))]
        let mut namespace: Option<String> = None;
        #[cfg(feature = "filesystem")]
        {
            let sessions = match &self.files {
                Some(files) => files.handoff().await.unwrap_or_else(|error| {
                    result = Err(error);
                    Vec::new()
                }),
                None => Vec::new(),
            };
            phase!(self.settings.shutdown, "successor sessions");
            let mounts = match &self.mounts {
                Some(owner) => owner.detach().await.unwrap_or_else(|error| {
                    result = Err(error);
                    Vec::new()
                }),
                None => Vec::new(),
            };
            phase!(self.settings.shutdown, "successor mounts");
            // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
            // 끊기지 않게 하는 것을 포함한다."
            // The successor connects the same peers. A Windows or macOS
            // resident hands its adapter or utun port and peers and releases
            // its tunnel interface before the successor opens the same port
            // with the stored key: a Windows resident carries traffic
            // through the successor start and releases its adapter after the
            // spawn, ahead of the listener the successor waits for. A
            // Linux successor holds this resident's tunnel namespace from its
            // start and serves the same kernel device with its peer sessions.
            #[cfg(all(
                any(target_os = "linux", target_os = "macos", windows),
                feature = "vpn"
            ))]
            let tunnel = match &self.vpn {
                Some(vpn) => vpn.handoff().await.unwrap_or_else(|error| {
                    result = Err(error);
                    None
                }),
                None => None,
            };
            phase!(self.settings.shutdown, "successor tunnel");
            #[cfg(all(target_os = "linux", feature = "vpn"))]
            {
                namespace =
                    tunnel.as_ref().map(|handoff| handoff.namespace.clone());
            }
            #[cfg(feature = "vpn")]
            let vpn = match &self.vpn {
                Some(vpn) => {
                    let peers = vpn.observation().await.map(|observation| {
                        observation["peers"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(|peer| peer["controller"].as_str())
                            .map(String::from)
                            .collect()
                    });
                    #[cfg(target_os = "macos")]
                    vpn.close().await;
                    peers.unwrap_or_else(|error| {
                        result = Err(error);
                        Vec::new()
                    })
                }
                None => Vec::new(),
            };
            arguments.push(format!(
                "{}={}",
                crate::consts::ARGUMENT_ADOPT,
                serde_json::to_string(&mounts::Adoption {
                    sessions,
                    mounts,
                    #[cfg(feature = "vpn")]
                    vpn,
                    #[cfg(all(
                        any(target_os = "linux", target_os = "macos", windows),
                        feature = "vpn"
                    ))]
                    tunnel,
                })?
            ));
        }
        phase!(self.settings.shutdown, "successor peers");
        arguments.push(crate::consts::COMMAND_DAEMON.into());
        let arguments =
            arguments.iter().map(String::as_str).collect::<Vec<_>>();
        // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로
        // 컨트롤러를 무중단 배포하라."
        // launchd keeps the process it started, so a macOS successor takes
        // this resident's process in place.
        let spawned: Result<u64> = cfg_select! {
            target_os = "macos" => {
                Err(crate::process::replace(program, &arguments))
            }
            _ => {
                self.settings
                    .processes
                    .spawn(program, &arguments, &self.settings.state, "", "")
                    .await
            }
        };
        phase!(self.settings.shutdown, "successor spawned");
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
        // 끊기지 않게 하는 것을 포함한다."
        // The successor opens the adapter after it claims the listener this
        // resident seals next, so the tunnel carries traffic until here.
        #[cfg(all(windows, feature = "filesystem", feature = "vpn"))]
        if let Some(vpn) = &self.vpn {
            vpn.close().await;
        }
        phase!(self.settings.shutdown, "successor tunnel closed");
        // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로
        // 컨트롤러를 무중단 배포하라."
        // The service manager takes the successor as its main process while
        // this resident still holds that role, so the successor keeps the
        // service and its failure starts the service again.
        #[cfg(target_os = "linux")]
        if let (Ok(_), Some(socket)) =
            (&spawned, &self.settings.environment.notify_socket)
        {
            result = result.and(crate::process::follow(socket, program).await);
        }
        phase!(self.settings.shutdown, "successor followed");
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
        // 끊기지 않게 하는 것을 포함한다."
        // The tunnel namespace lives while one descriptor names it, so this
        // resident keeps its own until the successor holds the same one.
        #[cfg(all(
            target_os = "linux",
            feature = "filesystem",
            feature = "vpn"
        ))]
        if let (Ok(_), Some(namespace)) = (&spawned, &namespace) {
            result =
                result.and(crate::process::holds(program, namespace).await);
        }
        phase!(self.settings.shutdown, "successor held");
        result.and(spawned.map(|_| ()))
    }

    #[cfg(feature = "inventory")]
    async fn discover(
        &self,
        user: &wasm_direct_console::User,
    ) -> Result<Value> {
        let scanner = self.scanner.as_ref().ok_or(ErrorKind::NotFound)?;
        let observation = scanner.native().await?;
        #[cfg(feature = "vpn")]
        let vpn = match &self.vpn {
            Some(vpn) => Some(vpn.observation().await?),
            None => None,
        };
        let owner = user.clone();
        self.ledger
            .update(move |ledger| {
                let document = ledger.document(&owner);
                observation.apply(document);
                #[cfg(feature = "vpn")]
                if let Some(vpn) = vpn {
                    crate::vpn::Sessions::apply(document, &vpn);
                }
                Ok(())
            })
            .await?;
        // 교시: "모두 즉각 반응하고" "인지가능한 모든 리소스를 등록해야 하므로"
        // Publish the native inventory before waiting on external clusters.
        self.wake.notify().await?;
        let known = self.ledger.document(user).await?.clusters;
        let observation = scanner.observe(known).await?;
        let owner = user.clone();
        self.ledger
            .update(move |ledger| {
                let document = ledger.document(&owner);
                observation.apply(document);
                Ok(serde_json::to_value(document)?)
            })
            .await
    }

    // 교시: "인지가능한 모든 리소스를 등록해야 하므로" "VPN 활성화 시
    // 네트워크 토폴로지에도 점선으로 표기해야 한다."
    #[cfg(feature = "vpn")]
    async fn record_vpn(&self, user: &wasm_direct_console::User) -> Result<()> {
        if let Some(vpn) = &self.vpn {
            let observation = vpn.observation().await?;
            let owner = user.clone();
            self.ledger
                .change(move |ledger| {
                    let changed = crate::vpn::Sessions::apply(
                        ledger.document(&owner),
                        &observation,
                    );
                    Ok(((), changed))
                })
                .await?;
        }
        Ok(())
    }

    // 교시: "리소스에 대한 모든 접근은 로컬 컨트롤러를 통해야 한다."
    async fn peer_address(
        &self,
        user: &wasm_direct_console::User,
        token: Option<&str>,
        controller: &str,
    ) -> Result<String> {
        let document = self.ledger.document(user).await?;
        let settings = self.configured(token, false).await?;
        let result = self
            .peers
            .address(
                &settings,
                &user.sub,
                token.ok_or(ErrorKind::PermissionDenied)?,
                controller,
                self.peer
                    .as_ref()
                    .ok_or(ErrorKind::NotFound)?
                    .endpoint(&self.identity.id, &document),
                #[cfg(feature = "vpn")]
                self.vpn.as_ref(),
            )
            .await;
        #[cfg(feature = "vpn")]
        self.record_vpn(user).await?;
        result
    }

    #[cfg(feature = "filesystem")]
    async fn peer_filesystem(
        &self,
        user: &wasm_direct_console::User,
        token: Option<&str>,
        controller: &str,
        location: &str,
        path: &str,
        read_only: bool,
    ) -> Result<Value> {
        let address = self.peer_address(user, token, controller).await?;
        let mut session = crate::peer::request(
            &self.settings,
            token.ok_or(ErrorKind::PermissionDenied)?,
            &format!("{address}/v1/files/export"),
            "POST",
            &serde_json::to_vec(
                &json!({"location":location,"path":path,"readOnly":read_only}),
            )?,
        )
        .await?;
        let id = session["session"].as_str().ok_or(ErrorKind::InvalidData)?;
        session["url"] = json!(format!(
            "{}/v1/files/stream/{id}",
            address.replacen("http://", "ws://", 1)
        ));
        Ok(session)
    }

    #[cfg(not(feature = "lifecycle"))]
    async fn execute(
        &self,
        user: &wasm_direct_console::User,
        path: &str,
        method: &str,
        token: Option<&str>,
        body: &[u8],
    ) -> Result<Value> {
        // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며, 콘솔은 stateless
        // frontend 일 뿐이다."
        #[cfg(all(windows, feature = "routing"))]
        if path == crate::routing::consts::PATH {
            return self
                .routing
                .as_ref()
                .ok_or(ErrorKind::NotFound)?
                .request(method, body)
                .await;
        }
        if admits!(
            plan,
            Workspace,
            path == "/v1/dashboards"
                || path == "/v1/notifications"
                || path.starts_with("/v1/notifications/")
        ) {
            return self.workspace.execute(user, path, method, body).await;
        }
        if admits!(plan, Profile, path == "/v1/profile" && method == "PUT") {
            let profile: wasm_direct_console::model::Profile =
                serde_json::from_slice(body)?;
            let owner = user.clone();
            return self
                .ledger
                .update(move |ledger| {
                    ledger.document(&owner).profile = profile.clone();
                    Ok(json!({"profile":profile}))
                })
                .await;
        }
        // 교시: "로컬이든 원격이든 리소스에 대한 모든 접근은 로컬 컨트롤러를
        // 통해야 한다."
        if admits!(plan, Catalog, path.starts_with("/v1/catalog/controllers")) {
            let token = token.ok_or(ErrorKind::PermissionDenied)?;
            // 교시: "콘솔은 리소스 취합과 컨트롤러 중계, 그리고 관련된 필수
            // 시설과 UI/UX 외엔 아무 기능도 없어야 한다."
            // The native workspace owns the relay-collected controller catalog.
            if method == "GET" {
                if path == "/v1/catalog/controllers" {
                    let mut workspace =
                        self.workspace.read(self, user, token).await?;
                    let now =
                        builtins::clock::wall_clock_now().await?.as_second();
                    return Ok(json!({
                        "controllers":workspace["document"]["controllers"].take(),
                        "now":now,
                    }));
                }
                if let Some(controller) = path
                    .strip_prefix("/v1/catalog/controllers/")
                    .and_then(|path| path.strip_suffix("/status"))
                {
                    let workspace =
                        self.workspace.read(self, user, token).await?;
                    let entry = workspace["document"]["controllers"]
                        .get(controller)
                        .ok_or(ErrorKind::NotFound)?;
                    return Ok(json!({
                        "id":controller,
                        "lastSeen":entry["lastSeen"],
                        "stopped":entry["stopped"],
                        "revoked":entry["revoked"],
                    }));
                }
            }
            return crate::peer::request(
                &self.settings,
                token,
                &format!(
                    "{}/api/{}",
                    self.settings.config.console_origin,
                    &path[12..]
                ),
                method,
                body,
            )
            .await;
        }
        if admits!(
            plan,
            WorkspaceRead,
            path == "/v1/workspace" && method == "GET"
        ) {
            // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며, 콘솔은
            // stateless frontend 일 뿐이다."
            return self
                .workspace
                .read(self, user, token.ok_or(ErrorKind::PermissionDenied)?)
                .await;
        }
        #[cfg(feature = "modec")]
        if admits!(plan, Modec, method == "POST" && path == "/v1/modec") {
            let command = serde_json::from_slice(body)?;
            // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수
            // 없다."
            let settings = self
                .configured(
                    token,
                    matches!(
                        &command,
                        crate::modec::Control::Talk { .. }
                            | crate::modec::Control::Start { .. }
                            | crate::modec::Control::Resume { .. }
                    ),
                )
                .await?;
            if matches!(
                &command,
                crate::modec::Control::Start { .. }
                    | crate::modec::Control::Resume { .. }
            ) {
                // Keep the explicit service owner in the restart inventory,
                // including a start made before the first resource scan.
                let owner = user.clone();
                self.ledger
                    .change(move |ledger| {
                        let changed =
                            !ledger.documents.contains_key(&owner.sub);
                        ledger.document(&owner);
                        Ok(((), changed))
                    })
                    .await?;
            }
            return self
                .channels()?
                .dispatch(
                    self.settings.filesystem,
                    &user.sub,
                    command,
                    &settings,
                )
                .await;
        }
        if admits!(plan, Status, method == "GET" && path == "/v1/status") {
            let owner = user.sub.clone();
            let accounts = self.settings.subsystems.accounts();
            let (linked, active) = self
                .ledger
                .read(move |ledger| {
                    Ok((
                        if accounts {
                            ledger.relay_registered(&owner)
                        } else {
                            ledger.cloud_links.contains_key(&owner)
                        },
                        ledger
                            .active
                            .as_ref()
                            .is_some_and(|active| active.sub == owner),
                    ))
                })
                .await?;
            return Ok(json!({"cloudLinked":linked,"localActive":active,
                "reporting":self.reporting().await?}));
        }
        #[cfg(feature = "desktop")]
        if admits!(plan, Desktop, method == "GET" && path == "/v1/desktop") {
            return self.desktops()?.capabilities(&self.settings).await;
        }
        #[cfg(feature = "inventory")]
        if admits!(plan, Telemetry, method == "GET" && path == "/v1/telemetry")
        {
            return Ok(serde_json::to_value(self.sample().await?)?);
        }
        // 교시: "원격 데스크톱도 마찬가지다, 로컬 컨트롤러가 없다면 원격
        // 데스크톱도 없다."
        #[cfg(feature = "desktop")]
        if admits!(
            plan,
            DesktopCreate,
            path == "/v1/desktop/sessions" && method == "POST"
        ) {
            let value: Value = serde_json::from_slice(body)?;
            let controller = value["controller"]
                .as_str()
                .ok_or(ErrorKind::InvalidInput)?;
            if controller == self.identity.id {
                let (start, result) = self
                    .desktop_http()?
                    .create(&self.settings, user, &value)
                    .await?;
                if let Err(error) = self
                    .desktops()?
                    .start(&self.settings, user, start, self.desktop_http()?)
                    .await
                {
                    if let Some(id) = result["session"].as_str() {
                        let _ = self.desktop_http()?.remove(user, id).await;
                    }
                    return Err(error);
                }
                return Ok(result);
            }
            let address = self.peer_address(user, token, controller).await?;
            let remote = crate::peer::request(
                &self.settings,
                token.ok_or(ErrorKind::PermissionDenied)?,
                &format!("{address}/v1/desktop/sessions"),
                "POST",
                body,
            )
            .await?;
            return self
                .desktop_http()?
                .proxy(&self.settings, user, &remote, &address)
                .await;
        }
        #[cfg(feature = "desktop")]
        if admits!(plan, DesktopRemove, method == "DELETE")
            && let Some(id) = path.strip_prefix("/v1/desktop/sessions/")
        {
            let value: Value = serde_json::from_slice(body)?;
            let controller = value["controller"]
                .as_str()
                .ok_or(ErrorKind::InvalidInput)?;
            if controller == self.identity.id {
                // 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기
                // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
                // Settle capture and its pending output before retiring the
                // HTTP registration that receives that output.
                let result = self.desktops()?.stop(user, id).await;
                self.desktop_http()?.remove(user, id).await?;
                return result;
            }
            let address = self.peer_address(user, token, controller).await?;
            let result = crate::peer::request(
                &self.settings,
                token.ok_or(ErrorKind::PermissionDenied)?,
                &format!("{address}{path}"),
                "DELETE",
                body,
            )
            .await;
            self.desktop_http()?.remove(user, id).await?;
            return result;
        }
        #[cfg(feature = "desktop")]
        if admits!(
            plan,
            DesktopStart,
            method == "POST" && path == "/v1/desktop/start"
        ) {
            return self
                .desktops()?
                .start(
                    &self.settings,
                    user,
                    serde_json::from_slice(body)?,
                    self.desktop_http()?,
                )
                .await;
        }
        #[cfg(feature = "desktop")]
        if admits!(
            plan,
            DesktopStop,
            method == "POST" && path == "/v1/desktop/stop"
        ) {
            let value: Value = serde_json::from_slice(body)?;
            return self
                .desktops()?
                .stop(
                    user,
                    value["session"].as_str().ok_or(ErrorKind::InvalidInput)?,
                )
                .await;
        }
        // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며, 콘솔은
        // stateless frontend 일 뿐이다."
        if admits!(plan, Peer, method == "GET" && path == "/v1/peer") {
            let document = self.ledger.document(user).await?;
            return Ok(serde_json::to_value(
                self.peer
                    .as_ref()
                    .ok_or(ErrorKind::NotFound)?
                    .endpoint(&self.identity.id, &document),
            )?);
        }
        #[cfg(feature = "vpn")]
        if admits!(plan, Vpn, method == "POST" && path == "/v1/vpn") {
            let vpn = self.vpn.as_ref().ok_or(ErrorKind::NotFound)?;
            let mut value: Value = serde_json::from_slice(body)?;
            let settings = self.configured(token, false).await?;
            if value["operation"] == "connect" {
                let result = vpn
                    .connect(
                        &settings,
                        serde_json::from_value(value["peer"].take())?,
                    )
                    .await;
                self.record_vpn(user).await?;
                return result;
            }
            // 교시: "암호화 등 각종 옵션은 모두 사용자가 선택할 수
            // 있어야 하고" Secret agreement stays between native peers;
            // the browser submits only preferences and receives metadata.
            if value["operation"] == "configure" {
                let result = vpn
                    .configure(
                        &settings,
                        token.ok_or(ErrorKind::InvalidInput)?,
                        serde_json::from_value(value["options"].take())?,
                    )
                    .await;
                self.record_vpn(user).await?;
                return result;
            }
            if value["operation"] == "agree" {
                token.ok_or(ErrorKind::InvalidInput)?;
                let result = vpn
                    .agree(
                        &settings,
                        serde_json::from_value(value["agreement"].take())?,
                    )
                    .await;
                self.record_vpn(user).await?;
                return result;
            }
            // 교시: "내가 명시한 기능들만 최소한의 깔끔하고 우아하고
            // 정렬된 디자인으로 구현한다." Only preparation creates an
            // interface; an unrelated operation cannot report that result.
            if value["operation"] != "prepare" {
                bail!(InvalidInput, "invalid VPN operation");
            }
            let document = self.ledger.document(user).await?;
            let config = value
                .get("config")
                .map(|value| serde_json::from_value(value.clone()))
                .transpose()?
                .unwrap_or_else(|| settings.config.vpn.clone());
            let result = vpn
                .prepare(
                    &settings,
                    self.peer
                        .as_ref()
                        .ok_or(ErrorKind::NotFound)?
                        .endpoint(&self.identity.id, &document),
                    config,
                )
                .await;
            self.record_vpn(user).await?;
            return result;
        }
        if admits!(plan, Remote, method == "POST" && path == "/v1/remote") {
            let value: Value = serde_json::from_slice(body)?;
            let controller = value["controller"]
                .as_str()
                .ok_or(ErrorKind::InvalidInput)?;
            let operation: Operation =
                serde_json::from_value(value["operation"].clone())?;
            let (method, path) = operation.route();
            let address = self.peer_address(user, token, controller).await?;
            // 교시: "각 서브시스템은 반드시 cfg feature 로 gated 되어야 한다."
            #[cfg(feature = "desktop")]
            if operation == Operation::Desktop {
                return crate::desktop::remote_capabilities(
                    &self.settings,
                    token.ok_or(ErrorKind::PermissionDenied)?,
                    &address,
                )
                .await;
            }
            return crate::peer::request(
                &self.settings,
                token.ok_or(ErrorKind::PermissionDenied)?,
                &format!("{address}{path}"),
                method,
                &serde_json::to_vec(&value["body"])?,
            )
            .await;
        }
        #[cfg(feature = "filesystem")]
        if admits!(
            plan,
            FilesExport,
            method == "POST" && path == "/v1/files/export"
        ) {
            let value: Value = serde_json::from_slice(body)?;
            let location =
                value["location"].as_str().ok_or(ErrorKind::InvalidInput)?;
            return self
                .files()?
                .mount(
                    &self.settings,
                    self.ledger.document(user).await?,
                    user,
                    location,
                    value["path"].as_str().unwrap_or_default(),
                    value["readOnly"].as_bool().unwrap_or(false),
                    false,
                )
                .await;
        }
        // 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬
        // 컨트롤러와 HTTP 프로토콜 상에서 통신하는 것을 원칙으로 한다."
        #[cfg(feature = "filesystem")]
        if admits!(
            plan,
            FilesCreate,
            method == "POST" && path == "/v1/files/sessions"
        ) {
            let mut value: Value = serde_json::from_slice(body)?;
            let controller = value["controller"]
                .as_str()
                .ok_or(ErrorKind::InvalidInput)?;
            if controller != self.identity.id {
                let location = value["location"]
                    .as_str()
                    .ok_or(ErrorKind::InvalidInput)?;
                let session = self
                    .peer_filesystem(
                        user, token, controller, location, "", false,
                    )
                    .await?;
                value["connections"] =
                    serde_json::to_value(filesystem_connections(&session)?)?;
            }
            return self
                .files()?
                .create_local(
                    &self.settings,
                    self.ledger.document(user).await?,
                    user,
                    &value,
                )
                .await;
        }
        if admits!(plan, Shutdown, method == "POST" && path == "/v1/shutdown") {
            return Ok(json!({"shutdown":true}));
        }
        #[cfg(feature = "filesystem")]
        if admits!(plan, Files, method == "POST" && path == "/v1/files") {
            let request: Value = serde_json::from_slice(body)?;
            if request.get("operation").is_some() {
                let document = self.ledger.document(user).await?;
                return self
                    .files()?
                    .execute(&self.settings, user, &document, &request)
                    .await;
            }
            let root = request["root"]
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .ok_or(ErrorKind::InvalidInput)?;
            let name =
                request["path"].as_str().ok_or(ErrorKind::InvalidInput)?;
            let path =
                shared_path(&self.settings.share_roots, root, name).await?;
            let metadata = builtins::fs::statx(&path).await?;
            if !metadata.is_file() || metadata.size > 8 << 20 {
                bail!(
                    InvalidInput,
                    "file exceeds 8 MiB or is not a regular file"
                );
            }
            let stored_name = format!(
                "shared/{}/{}",
                wasm_direct_console::model::tenant(&user.sub),
                wasm_direct_console::model::tenant(&path)
            );
            self.settings
                .filesystem
                .import(&path, &stored_name, &[], false)
                .await?;
            self.settings.filesystem.flush().await?;
            let bytes = self.settings.filesystem.read(&stored_name).await?;
            return Ok(json!({"name":name,"contents":STANDARD.encode(bytes)}));
        }
        #[cfg(feature = "filesystem")]
        if admits!(plan, Shares, method == "GET" && path == "/v1/shares") {
            return Ok(
                json!({"shares":self.settings.share_roots.iter().enumerate().map(|(id, root)|
                json!({"id":id,"name":root.file_name().unwrap_or_default()})).collect::<Vec<_>>()}),
            );
        }
        // 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
        // 서브시스템이기도 하다."
        #[cfg(feature = "filesystem")]
        if admits!(plan, Mount, method == "POST" && path == "/v1/mount") {
            return self
                .mounts
                .as_ref()
                .ok_or(ErrorKind::NotFound)?
                .mount(user, token, serde_json::from_slice(body)?)
                .await;
        }
        #[cfg(feature = "filesystem")]
        if admits!(plan, Unmount, method == "POST" && path == "/v1/umount") {
            let request: Value = serde_json::from_slice(body)?;
            let id = request["id"].as_str().ok_or(ErrorKind::InvalidInput)?;
            return self
                .mounts
                .as_ref()
                .ok_or(ErrorKind::NotFound)?
                .unmount(user, id)
                .await;
        }
        // 교시: "클러스터 등록이나 파일시스템 등록, 설정 가져오기,
        // 새로고침 따위를 사용자가 직접 하는 경우가 없어야 한다."
        if admits!(
            plan,
            Resources,
            method == "GET" && matches!(path, "/v1/resources" | "/v1/local")
        ) {
            let mut document =
                serde_json::to_value(self.ledger.document(user).await?)?;
            // 교시: "인지가능한 모든 리소스를 등록해야 하므로, 클러스터
            // 등록이나 파일시스템 등록, 설정 가져오기, 새로고침 따위를
            // 사용자가 직접 하는 경우가 없어야 한다."
            #[cfg(all(target_os = "linux", feature = "filesystem"))]
            crate::files::catalog::project(&mut document).await?;
            return Ok(document);
        }
        Err(ErrorKind::NotFound.into())
    }
}

// 교시: "각 서브시스템은 반드시 cfg feature 로 gated 되어야 한다."
#[cfg(feature = "relay")]
async fn bridge_pause(
    state: &State,
    pause: core::time::Duration,
) -> Result<()> {
    // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
    // The pause awaits its delay and the stop watch together through eDMA
    // recv, so a failed relay round costs one wake.
    let stop = state.settings.shutdown.watch().await?;
    let answer = {
        let requested = stop.wait().fuse();
        futures::pin_mut!(requested);
        // 교시: "모든 기능, 분기, 예외 처리는 항상 '작동이 되어야 하는
        // 상황'을 원칙으로 하며"
        // A signal that interrupts the pause gives the bridge the same pause
        // again, so the relay owner keeps its connection.
        let answer = loop {
            let delay = crate::time::delay(pause).fuse();
            futures::pin_mut!(delay);
            match futures::select! {
                stopped = requested => break stopped,
                delayed = delay => delayed,
            } {
                Err(error) if *error.kind() == ErrorKind::Interrupted => {}
                delayed => break delayed,
            }
        };
        // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만
        // 가능하고, 예외는 없다."
        // Settle the submitted stop wait before releasing its descriptor.
        if !futures::future::FusedFuture::is_terminated(&requested)
            && stop.release().await.is_ok()
        {
            let _ = requested.await;
        }
        answer
    };
    let unwatched = stop.close().await;
    answer.and(unwatched)
}

#[cfg(feature = "relay")]
async fn command_interval(
    state: &State,
    finished: &crate::shutdown::Signal,
) -> Result<()> {
    // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
    // The keepalive awaits its interval, the command completion and the stop
    // watch together through eDMA recv, so a running command costs one wake
    // per interval.
    let complete = finished.watch().await?;
    let stop = match state.settings.shutdown.watch().await {
        Ok(stop) => stop,
        Err(error) => {
            let _ = complete.close().await;
            return Err(error);
        }
    };
    let answer = {
        let completed = complete.wait().fuse();
        let requested = stop.wait().fuse();
        futures::pin_mut!(completed, requested);
        // 교시: "모든 기능, 분기, 예외 처리는 항상 '작동이 되어야 하는
        // 상황'을 원칙으로 하며"
        // A signal that interrupts the interval gives the keepalive the same
        // interval again, so the running command keeps its report.
        let answer = loop {
            let delay = crate::time::delay(consts::COMMAND_INTERVAL).fuse();
            futures::pin_mut!(delay);
            match futures::select! {
                completed = completed => break completed,
                stopped = requested => break stopped,
                delayed = delay => delayed,
            } {
                Err(error) if *error.kind() == ErrorKind::Interrupted => {}
                delayed => break delayed,
            }
        };
        // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만
        // 가능하고, 예외는 없다."
        // Settle each submitted wait before releasing its descriptor.
        if !futures::future::FusedFuture::is_terminated(&completed)
            && complete.release().await.is_ok()
        {
            let _ = completed.await;
        }
        if !futures::future::FusedFuture::is_terminated(&requested)
            && stop.release().await.is_ok()
        {
            let _ = requested.await;
        }
        answer
    };
    let finished = complete.close().await;
    let unwatched = stop.close().await;
    answer.and(finished).and(unwatched)
}

#[cfg(feature = "relay")]
async fn publish_report(
    state: &State,
    user: &wasm_direct_console::User,
    snapshot: Option<Snapshot>,
    outcomes: Vec<Outcome>,
) -> Result<wasm_direct_console::control::Reply> {
    let reporting = state.reporting.as_ref().ok_or(ErrorKind::NotConnected)?;
    reporting.stage("identity").await?;
    let telemetry = cfg_select! {
        // 교시: "느긋할 땐 자원을 절약하고 바쁠 땐 DPDK 가 되는"
        // Counters are read for a relay link that answers; the
        // report after a failed exchange reaches the relay
        // with the empty sample.
        feature = "inventory" => match &state.telemetry {
            Some(_) if reporting.answered().await? => state.sample().await?,
            _ => wasm_direct_console::telemetry::Sample::default(),
        },
        _ => wasm_direct_console::telemetry::Sample::default(),
    };
    let reply = relay::report(
        &state.settings,
        &state.identity,
        user,
        &Report {
            info: state.identity.info().await,
            snapshot,
            outcomes,
        },
        reporting,
        &telemetry,
    )
    .await?;
    let mut config = state.settings.config.clone();
    config.drivers = reply.drivers.clone();
    config.validate()?;
    state.publish_drivers(&reply.drivers).await?;
    Ok(reply)
}

#[cfg(feature = "relay")]
async fn execute_command(
    state: &State,
    user: &wasm_direct_console::User,
    command: &wasm_direct_console::control::Command,
) -> Result<Outcome> {
    let body = serde_json::to_vec(&command.request.body)?;
    let (method, route) = command.request.operation.route();
    // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
    // wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당
    // 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는 식으로
    // 작업 큐를 구성해 처리해야 한다."
    let completion = builtins::pipe::pipe2(consts::REPLIES).await?;
    let (complete, complete_work) = crate::shutdown::Signal::open().await?;
    let execution = async {
        let result = state
            .remote_request(user, &command.id, route, method, &body)
            .await;
        let signalled = complete.request().await.map(|_| ());
        let sent = completion.tx.send(true).await;
        let closed = completion.tx.close().await;
        (result, signalled.and(sent).and(closed))
    };
    let keepalive = async {
        let result = {
            let mut finished =
                core::pin::pin!(crate::task::receive(&completion.rx));
            loop {
                let pause = core::pin::pin!(command_interval(state, &complete));
                match futures::future::select(finished.as_mut(), pause).await {
                    futures::future::Either::Left((result, pause)) => {
                        let settled = pause.await;
                        break result.map(|_| ()).and(settled);
                    }
                    futures::future::Either::Right((result, _)) => {
                        if let Err(error) = result {
                            let _ = finished.as_mut().await;
                            break Err(error);
                        }
                    }
                }
                match state.settings.shutdown.stopped().await {
                    Ok(false) => {}
                    result => {
                        let settled = finished.as_mut().await.map(|_| ());
                        break result.map(|_| ()).and(settled);
                    }
                }
                let _ = publish_report(state, user, None, Vec::new()).await;
            }
        };
        let closed = completion.rx.close().await;
        result.and(closed)
    };
    // Both the reply read and the heartbeat exchange settle before their
    // queue owner and stop subscription are released.
    let ((result, completed), heartbeat) =
        futures::future::join(execution, keepalive).await;
    let closed = complete.close().await;
    let joined = complete_work.busy_join().await;
    completed.and(heartbeat).and(closed).and(joined)?;
    let outcome = match result {
        Ok(value) => Outcome {
            id: command.id.clone(),
            state: CommandState::Succeeded,
            result: value,
            error: None,
        },
        Err(error) => Outcome {
            id: command.id.clone(),
            state: if *error.kind() == ErrorKind::Interrupted {
                CommandState::Uncertain
            } else {
                CommandState::Failed
            },
            result: Value::Null,
            error: Some(error.to_string()),
        },
    };
    Ok(outcome)
}

#[cfg(feature = "relay")]
struct Watching {
    stop: crate::shutdown::Signal,
    signal: LocalJoinHandle<Result<()>>,
    work: LocalJoinHandle<()>,
}

#[cfg(feature = "relay")]
impl Watching {
    async fn open(
        state: Rc<State>,
        user: wasm_direct_console::User,
    ) -> Result<Self> {
        let (stop, signal) = crate::shutdown::Signal::open().await?;
        let work = watch_commands(state, user, stop.clone());
        Ok(Self { stop, signal, work })
    }

    async fn close(self) -> Result<()> {
        let stopped = self.stop.request().await;
        self.work.busy_join().await;
        let closed = self.stop.close().await;
        let joined = self.signal.busy_join().await;
        stopped?;
        closed.and(joined)
    }
}

#[cfg(feature = "relay")]
fn watch_commands(
    state: Rc<State>,
    user: wasm_direct_console::User,
    cancelled: crate::shutdown::Signal,
) -> LocalJoinHandle<()> {
    spawn_local(async move {
        let mut sequence = 0;
        let mut connection = relay::Connection::default();
        // 교시: "느긋할 땐 자원을 절약하고 바쁠 땐 DPDK 가 되는"
        // A relay that keeps failing gets doubled pauses up to the limit.
        let mut pause = consts::BRIDGE_PAUSE;
        while !cancelled.stopped().await.unwrap_or(true)
            && !state.settings.shutdown.stopped().await.unwrap_or(true)
        {
            match relay::events(
                &state.settings,
                &state.identity,
                &user,
                sequence,
                &cancelled,
                &mut connection,
            )
            .await
            {
                Ok(next) => {
                    pause = consts::BRIDGE_PAUSE;
                    if next != sequence {
                        sequence = next;
                        let _ = state.wake.notify().await;
                    }
                }
                Err(error) => {
                    if *error.kind() == ErrorKind::PermissionDenied {
                        break;
                    }
                    if bridge_pause(&state, pause).await.is_err() {
                        break;
                    }
                    pause = (pause * 2).min(consts::BRIDGE_PAUSE_LIMIT);
                }
            }
        }
        let _ = connection.close().await;
    })
}

#[cfg(feature = "relay")]
async fn bridge(state: Rc<State>) -> Result<()> {
    let reporting = state.reporting.as_ref().ok_or(ErrorKind::NotConnected)?;
    let mut revisions = BTreeMap::<String, u64>::new();
    let mut pending = BTreeMap::<String, (Outcome, bool)>::new();
    let mut watchers = BTreeMap::<(String, u64), Watching>::new();
    let result = async {
        loop {
            let mut completed = false;
            let mut answered = false;
            if state.settings.shutdown.stopped().await? {
                return Ok(());
            }
            reporting.stage("ledger").await?;
            let users = state
                .ledger
                .read({
                    let accounts = state.settings.subsystems.accounts();
                    move |ledger| {
                        Ok(ledger
                            .cloud_links
                            .values()
                            .filter(|_| !accounts)
                            .map(|user| {
                                (
                                    user.clone(),
                                    ledger.cloud_generation(&user.sub),
                                )
                            })
                            .collect::<Vec<_>>())
                    }
                })
                .await?;
            let departed = watchers
                .keys()
                .filter(|(subject, generation)| {
                    !users.iter().any(|(user, current)| {
                        &user.sub == subject && current == generation
                    })
                })
                .cloned()
                .collect::<Vec<_>>();
            for key in departed {
                if let Some(watcher) = watchers.remove(&key) {
                    watcher.close().await?;
                }
            }
            for (user, generation) in &users {
                let key = (user.sub.clone(), *generation);
                if !watchers.contains_key(&key) {
                    watchers.insert(
                        key,
                        Watching::open(state.clone(), user.clone()).await?,
                    );
                }
            }
            for (user, generation) in users {
                let now = builtins::clock::wall_clock_now().await?.as_second();
                let snapshot = {
                    let document = state.ledger.document(&user).await?;
                    if revisions.get(&user.sub).copied()
                        != Some(document.revision)
                    {
                        Some(Snapshot::from_document(&document, now))
                    } else {
                        None
                    }
                };
                let sent_revision =
                    snapshot.as_ref().map(|snapshot| snapshot.revision);
                let outcomes = pending
                    .get(&user.sub)
                    .map(|(outcome, _)| vec![outcome.clone()])
                    .unwrap_or_default();
                relay::trace(format_args!(
                    "report revision {:?}, completions {}",
                    sent_revision,
                    outcomes.len()
                ));
                let reply =
                    match publish_report(&state, &user, snapshot, outcomes)
                        .await
                    {
                        Ok(reply) => {
                            answered = true;
                            state
                                .enrollments
                                .report(user.sub.clone(), generation, Ok(()))
                                .await?;
                            reply
                        }
                        Err(error) => {
                            // An unavailable peer leaves the filesystem journal
                            // and last acknowledged
                            // report intact for the next pass.
                            // 교시: "직접 화면과 로그를 보면서 제어하는 방식만
                            // 허용한다."
                            #[cfg(feature = "lifecycle-trace")]
                            {
                                let bytes =
                                    format!("controller report: {error}\n");
                                let _ = builtins::pipe::write(
                                    bytes.as_bytes(),
                                    2,
                                    bytes.len() as u64,
                                    false,
                                )
                                .await;
                            }
                            wasm_direct_core::tracing::debug!(
                                "controller report: {error}"
                            );
                            if *error.kind() == ErrorKind::PermissionDenied {
                                let owner = user.sub.clone();
                                state
                                    .ledger
                                    .change(move |ledger| {
                                        let changed = ledger
                                            .disconnect(&owner, generation);
                                        Ok(((), changed))
                                    })
                                    .await?;
                            }
                            state
                                .enrollments
                                .report(
                                    user.sub.clone(),
                                    generation,
                                    Err(error),
                                )
                                .await?;
                            continue;
                        }
                    };
                if let Some(revision) = sent_revision {
                    revisions.insert(user.sub.clone(), revision);
                }
                if let Some((outcome, shutdown)) = pending.get(&user.sub) {
                    if reply.acknowledged.contains(&outcome.id) {
                        let shutdown = *shutdown;
                        pending.remove(&user.sub);
                        if shutdown {
                            state.settings.shutdown.request().await?;
                            return Ok(());
                        }
                    }
                }
                if pending.contains_key(&user.sub) {
                    continue;
                }
                if let Some(command) = reply.command {
                    relay::trace(format_args!(
                        "command {:?}",
                        command.request.operation
                    ));
                    reporting.stage("command").await?;
                    let outcome =
                        execute_command(&state, &user, &command).await?;
                    let shutdown = command.request.operation
                        == Operation::Shutdown
                        && outcome.state == CommandState::Succeeded;
                    pending.insert(user.sub.clone(), (outcome, shutdown));
                    completed = true;
                    // Mutations publish the resulting OS state. Read results
                    // reference the snapshot the gateway already acknowledged.
                    if !matches!(
                        command.request.operation,
                        Operation::Resources
                            | Operation::Shares
                            | Operation::Files
                    ) {
                        revisions.remove(&user.sub);
                    }
                }
            }
            // A completed command is published on the next pass. The idle
            // report interval does not delay its result or the next command.
            // 교시: "느긋할 땐 자원을 절약하고 바쁠 땐 DPDK 가 되는"
            // A pass that reaches no relay lengthens the report cadence, and
            // a notification still wakes the next pass at once.
            if completed {
                wasm_direct_core::future::yield_now().await;
            } else {
                state.wake.pace(answered).await?;
                state.wake.next().await?;
            }
        }
    }
    .await;
    let mut closed = Ok(());
    for watcher in watchers.into_values() {
        closed = closed.and(watcher.close().await);
    }
    result.and(closed)
}

// 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만 허용하고,
// 예외는 없다."
#[cfg(feature = "filesystem")]
pub(crate) fn filesystem_connections(session: &Value) -> Result<Vec<Value>> {
    let queues = session["queues"].as_u64().ok_or(ErrorKind::InvalidData)?;
    Ok((1..=queues).map(|id| json!({
        "url":session["url"],
        "authentication":{"role":"mount","session":session["session"],"secret":session["secret"],"queue":id},
        "parameters":{"id":id,"depth":session["depth"],"bytes":session["bytes"]},
        "namespace":session["namespace"],
    })).collect())
}

// 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시 홀펀칭해
// 고성능 VPN 을 뚫어 사용하라고 했다. VPN 홀펀칭 외 목적의 중계란 없다."
async fn handle_peer(
    state: Rc<State>,
    handle: HttpHandle,
) -> Result<HttpResponse> {
    let path = handle.path().to_string();
    if handle.method() == &wasm_direct_http::HttpMethod::GET {
        if let Some(peer) = &state.peer
            && path.strip_prefix("/peer/") == Some(peer.instance.as_str())
        {
            // 교시: "직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
            crate::relay::trace("peer identity request received");
            let body = serde_json::to_vec(
                &json!({"controller":state.identity.id,"instance":peer.instance}),
            )?;
            return handle.response(200).await?.body(&body).await;
        }
    }
    handle_request(state, handle, true).await
}

async fn handle(state: Rc<State>, handle: HttpHandle) -> Result<HttpResponse> {
    #[cfg(feature = "lifecycle-trace")]
    let serial = {
        let mut routes = state.routes.borrow_mut();
        routes.0 += 1;
        let serial = routes.0;
        routes
            .1
            .insert(serial, format!("{} {}", handle.method(), handle.path()));
        serial
    };
    #[cfg(feature = "lifecycle-trace")]
    let traced = state.clone();
    let answer = handle_request(state, handle, false).await;
    #[cfg(feature = "lifecycle-trace")]
    traced.routes.borrow_mut().1.remove(&serial);
    answer
}

// 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며, 콘솔은 stateless
// frontend 일 뿐이다."
async fn handle_request(
    state: Rc<State>,
    mut handle: HttpHandle,
    peer: bool,
) -> Result<HttpResponse> {
    let path = handle.path().to_string();
    let method = handle.method().to_string();
    let host = state.settings.listen.to_string();
    let origin = handle.get_header_first("Origin").map(str::to_string);
    // 교시: "오직 로컬 컨트롤러 제어만 가능하다." The tunnel transport
    // marks forwarded traffic independently from browser-supplied headers.
    let local = !peer
        && state.settings.listen.ip().is_loopback()
        && origin.as_deref()
            == Some(state.settings.config.console_origin.as_str())
        && handle
            .get_header_first(wasm_direct_console::auth::RELAY_HEADER)
            .is_none()
        && state.settings.subsystems.accounts();
    let allowed = origin
        .as_deref()
        .is_none_or(|origin| origin == state.settings.config.console_origin);
    if (!peer && handle.host() != host) || !allowed {
        return handle
            .response(403)
            .await?
            .body(b"{\"error\":\"origin or host rejected\"}")
            .await;
    }
    // 교시: "컨트롤러 파생을 포함해 모든 컨트롤러 생애주기에서 로그
    // 파일은 하나 뿐이다." Native workers send to the resident owner.
    if !peer
        && origin.is_none()
        && method == "POST"
        && path == crate::platform::DIAGNOSTIC_PATH
    {
        let record: crate::platform::DiagnosticRecord =
            serde_json::from_slice(&handle.body().await?)?;
        let diagnostics = state
            .settings
            .diagnostics
            .as_ref()
            .ok_or(ErrorKind::NotConnected)?;
        diagnostics.write(record.level, &record.message).await?;
        return handle.response(204).await?.body(&[]).await;
    }
    // 교시: "설치 마법사는 최초 설치, 수동 업데이트 (이미 설치되어있는데
    // 새 설치 마법사를 켠 경우), 삭제 (프로그램 및 기능 연동) 를 지원해야
    // 한다."
    #[cfg(feature = "lifecycle")]
    if !peer && origin.is_none() && method == "POST" && path == "/v1/lifecycle"
    {
        let body = handle.body().await?;
        let request: Value = serde_json::from_slice(&body)?;
        let shutdown = request["operation"] == "shutdown";
        let answer = if shutdown {
            Ok(json!({"shutdown":true}))
        } else if request["operation"] == "update" {
            match &state.updates {
                Some(updates) => {
                    // 교시: "설치 중에는 인터넷에 접근하는 일이 없어야 한다."
                    let drivers =
                        serde_json::from_value(request["drivers"].clone())?;
                    let release =
                        updates.refresh(&state.settings, drivers).await?;
                    state.publish_drivers(&release.drivers).await?;
                    Ok(serde_json::to_value(release)?)
                }
                None => Err(ErrorKind::NotFound.into()),
            }
        } else {
            Err(ErrorKind::InvalidInput.into())
        };
        let (status, value) =
            response(answer, &method, &path, &state.settings).await;
        let bytes = serde_json::to_vec(&value)?;
        let mut response = handle.response(status).await?;
        response.append_header("Content-Type", "application/json");
        let result = response.body(bytes).await;
        if status == 200 && shutdown {
            state.settings.shutdown.request().await?;
        }
        return result;
    }
    #[cfg(feature = "desktop")]
    if method == "GET"
        && let Some(id) = path.strip_prefix("/v1/desktop/stream/")
    {
        return state
            .desktop_http()?
            .stream(
                &state.settings,
                id,
                handle,
                #[cfg(feature = "accounts")]
                state.stream_authentication(local).await?,
            )
            .await;
    }
    #[cfg(feature = "filesystem")]
    if method == "GET"
        && let Some(id) = path.strip_prefix("/v1/files/stream/")
    {
        return state
            .files()?
            .local_stream(
                id,
                handle,
                #[cfg(feature = "accounts")]
                state.stream_authentication(local).await?,
            )
            .await;
    }
    let (status, bytes) = if method == "OPTIONS" {
        (204, Vec::new())
    } else if !peer
        && origin.is_none()
        && method == "POST"
        && path == "/v1/shutdown"
    {
        // 교시: "컨트롤러도 마찬가지로 내 화면에 터미널 따위를 띄우는 일이 없게
        // 하라." The native installer addresses this installation's
        // loopback HTTP listener. Its shutdown joins the same request
        // and connection owners.
        (
            200,
            state.requests.execute(requests::Operation::Stop).await?,
        )
    } else if method == "GET"
        && matches!(path.as_str(), "/healthz" | "/v1/info")
    {
        cfg_select! {
            all(windows, feature = "lifecycle") => (
                200,
                state.dispatch_bytes(&path, &method, "", &[], local).await?,
            ),
            _ => {{
                let native_file_drag = cfg_select! {
                    all(feature = "desktop", any(target_os = "linux", windows)) => {
                        match &state.exports {
                            Some(exports) => exports.available().await?,
                            None => false,
                        }
                    }
                    _ => false,
                };
                // 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야
                // 한다."
                let request_handoff = cfg_select! {
                    feature = "lifecycle" => handoff::info(),
                    _ => Value::Null,
                };
                let release = cfg_select! {
                    feature = "lifecycle" => match &state.updates {
                        Some(updates) => {
                            serde_json::to_value(updates.read().await?)?
                        }
                        None => Value::Null,
                    },
                    _ => Value::Null,
                };
                (
                    200,
                    serde_json::to_vec(
                        &json!({"controller":true,"version":release_version(&release),
            "platform":crate::platform::OS,"arch":crate::platform::ARCH,
            "controllerId":state.identity.id,
            "nativeFileDrag":native_file_drag,
            "requestHandoff":request_handoff,
            "release":release,
            "subsystems":state.settings.subsystems,
            "capabilities":state.settings.subsystems.capabilities()}),
                    )?,
                )
            }}
        }
    } else {
        let result = async {
            let authorization = handle.get_header_first("Authorization");
            let token = if local && authorization.is_none() {
                String::new()
            } else {
                auth::bearer(authorization)?.to_string()
            };
            if handle
                .get_header_first("Content-Length")
                .and_then(|s| s.parse::<u64>().ok())
                .is_some_and(|n| n > 4 << 20)
            {
                bail!(InvalidInput, "request exceeds 4 MiB");
            }
            let body = handle.body().await?;
            if body.len() > 4 << 20 {
                bail!(InvalidInput, "request exceeds 4 MiB");
            }
            state
                .request(path.clone(), method.clone(), token, body, local)
                .await
        }
        .await;
        response_bytes(result, &method, &path, &state.settings).await?
    };
    let mut response = handle.response(status).await?;
    response.append_header("Content-Type", "application/json");
    response.append_header("Cache-Control", "no-store");
    response.append_header("X-Content-Type-Options", "nosniff");
    response.append_header(
        "Access-Control-Allow-Origin",
        &state.settings.config.console_origin,
    );
    response.append_header("Vary", "Origin");
    response.append_header(
        "Access-Control-Allow-Methods",
        "GET, POST, PUT, PATCH, DELETE, OPTIONS",
    );
    response.append_header(
        "Access-Control-Allow-Headers",
        "Authorization, Content-Type",
    );
    response.append_header("Access-Control-Allow-Private-Network", "true");
    let result = response.body(bytes).await;
    if status == 200 && path == "/v1/shutdown" {
        state.settings.shutdown.request().await?;
    }
    result
}

// 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
async fn response_bytes(
    result: Result<Vec<u8>>,
    method: &str,
    path: &str,
    settings: &Settings,
) -> Result<(u16, Vec<u8>)> {
    match result {
        Ok(bytes) => Ok((200, bytes)),
        Err(error) => {
            let (status, value) =
                response(Err(error), method, path, settings).await;
            Ok((status, serde_json::to_vec(&value)?))
        }
    }
}

// 교시: "직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
async fn response(
    result: Result<Value>,
    method: &str,
    path: &str,
    settings: &Settings,
) -> (u16, Value) {
    match result {
        Ok(value) => (200, value),
        Err(error) => {
            let message = format!("{method} {path}: {error:?}\n");
            if let Some(diagnostics) = &settings.diagnostics {
                let _ = diagnostics
                    .write(crate::platform::DiagnosticLevel::Error, &message)
                    .await;
            }
            let _ = builtins::pipe::write(
                message.as_bytes(),
                2,
                message.len() as u64,
                false,
            )
            .await;
            let status = match error.kind() {
                ErrorKind::PermissionDenied => 401,
                ErrorKind::NotFound => 404,
                ErrorKind::AlreadyExists => 409,
                ErrorKind::Unsupported => 501,
                ErrorKind::InvalidInput | ErrorKind::InvalidData => 400,
                ErrorKind::TimedOut => 504,
                _ => 500,
            };
            (status, json!({"error":error.to_string()}))
        }
    }
}

async fn supervise(state: Rc<State>) -> Result<()> {
    // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
    // Supervision awaits its tick and the stop watch together, so a stop
    // ends the loop at once and each tick asks the stop owner nothing.
    let stop = state.settings.shutdown.watch().await?;
    let answer = ticks(&state, &stop).await;
    let unwatched = stop.close().await;
    answer.and(unwatched)
}

async fn ticks(state: &Rc<State>, stop: &crate::shutdown::Watch) -> Result<()> {
    // 교시: "인지가능한 모든 리소스를 등록해야 하므로, 클러스터 등록이나
    // 파일시스템 등록, 설정 가져오기, 새로고침 따위를 사용자가 직접 하는
    // 경우가 없어야 한다."
    // A started resident, a successor included, takes its native census at
    // the first tick, so every peer reads its resources from that census on.
    let mut elapsed = state.settings.rescan_secs.saturating_mul(10);
    let mut steps = consts::SUPERVISION_STEPS;
    #[cfg(all(feature = "desktop", any(target_os = "linux", windows)))]
    let mut gesture = true;
    #[cfg(feature = "lifecycle")]
    let mut next_update = 0;
    // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
    // The release owner answers a poll when its preparation lands, so the
    // drivers of a landed release reach the catalog at that answer alone.
    let mut polling: Option<
        core::pin::Pin<
            alloc::boxed::Box<
                dyn Future<
                    Output = Result<Vec<wasm_direct_console::config::Driver>>,
                >,
            >,
        >,
    > = None;
    let requested = stop.wait().fuse();
    let delay = crate::time::delay(consts::SUPERVISION_DELAY).fuse();
    futures::pin_mut!(requested, delay);
    loop {
        wasm_direct_core::future::yield_now().await;

        // 교시: "버전은 get.mobilex.kr 에서 공표하며, 컨트롤러는 30분
        // 단위 주기로 버전을 확인해 무중단 롤아웃을 한다."
        #[cfg(feature = "lifecycle")]
        if polling.is_none()
            && let Some(updates) = &state.updates
        {
            let now = crate::tool::now_ms().await;
            if now >= next_update {
                let updates = updates.clone();
                let settings = state.settings.clone();
                polling = Some(alloc::boxed::Box::pin(async move {
                    Ok(updates.poll(&settings).await?.drivers)
                }));
                next_update = now.saturating_add(
                    state.settings.update_secs.saturating_mul(1000),
                );
            }
        }

        let delayed = {
            let polled = async {
                match polling.as_mut() {
                    Some(polled) => polled.await,
                    None => core::future::pending().await,
                }
            }
            .fuse();
            futures::pin_mut!(polled);
            futures::select! {
                stopped = requested => return stopped,
                delayed = delay => futures::future::Either::Left(delayed),
                drivers = polled => futures::future::Either::Right(drivers),
            }
        };
        let delayed = match delayed {
            futures::future::Either::Left(delayed) => delayed,
            // The release owner writes a failed rollout to the diagnostics
            // log, and the next poll lands the next release.
            futures::future::Either::Right(drivers) => {
                polling = None;
                if let Ok(drivers) = drivers {
                    let _ = crate::task::observe(
                        state.settings.diagnostics.as_ref(),
                        consts::SUPERVISION_TICK,
                        state.publish_drivers(&drivers),
                    )
                    .await;
                }
                continue;
            }
        };
        elapsed += steps;
        // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
        // The next tick lands at the next due owner: each second while the
        // gesture watch stands, else at the export clean and mount observation.
        steps = cfg_select! {
            all(feature = "desktop", any(target_os = "linux", windows)) => {
                if gesture {
                    consts::SUPERVISION_STEPS
                } else {
                    consts::SUPERVISION_OBSERVE
                        - elapsed % consts::SUPERVISION_OBSERVE
                }
            }
            _ => {
                consts::SUPERVISION_OBSERVE
                    - elapsed % consts::SUPERVISION_OBSERVE
            }
        };
        delay.set(
            crate::time::delay(core::time::Duration::from_millis(
                consts::SUPERVISION_STEP_MS * steps,
            ))
            .fuse(),
        );
        match delayed {
            Ok(()) => (),
            Err(error) if *error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
        // 교시: "모든 기능, 분기, 예외 처리는 항상 '작동이 되어야 하는
        // 상황'을 원칙으로 하며"
        // A tick error lands in the diagnostics log and the next tick runs
        // the same owners again, so the resident keeps serving.
        let tick = async {
            // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
            // The export owner ends its gesture watch once and keeps it ended,
            // so the tick asks that owner only while the watch stands.
            #[cfg(all(feature = "desktop", any(target_os = "linux", windows)))]
            if gesture
                && elapsed % 10 == 0
                && let Some(exports) = &state.exports
            {
                gesture = exports.available().await?;
            }
            #[cfg(all(feature = "desktop", any(target_os = "linux", windows)))]
            if elapsed % consts::SUPERVISION_OBSERVE == 0
                && let Some(exports) = &state.exports
            {
                exports.clean().await?;
            }
            #[cfg(feature = "filesystem")]
            if elapsed % consts::SUPERVISION_OBSERVE == 0
                && let Some(mounts) = &state.mounts
            {
                mounts.observe().await?;
            }
            #[cfg(feature = "inventory")]
            if state.settings.subsystems.inventory()
                && state.settings.rescan_secs != 0
                && elapsed >= state.settings.rescan_secs.saturating_mul(10)
            {
                elapsed = 0;
                let user = state
                    .ledger
                    .read(|ledger| Ok(ledger.active.clone()))
                    .await?;
                if let Some(user) = user {
                    // 교시: "작업담당자 task 를 전용으로 만들어 작업을
                    // 비동기 제출+대기하는 식으로 작업 큐를 구성해"
                    // The enrollment owner coalesces inventory work while this
                    // task keeps the update, desktop and mount owners running.
                    state.enrollments.discover(user).await?;
                }
            }
            Ok::<(), wasm_direct_core::error::Error>(())
        };
        let _ = crate::task::observe(
            state.settings.diagnostics.as_ref(),
            consts::SUPERVISION_TICK,
            tick,
        )
        .await;
    }
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
// A Linux successor holds the handed tunnel namespace from its first moment,
// so the namespace outlives the resident it succeeds; the adoption keeps its
// handed form when it names no tunnel.
#[cfg(all(
    target_os = "linux",
    feature = "lifecycle",
    feature = "filesystem",
    feature = "vpn"
))]
pub fn hold(adoption: String) -> String {
    let held = (|| {
        let mut parsed: mounts::Adoption = serde_json::from_str(&adoption)?;
        if let Some(handoff) = &mut parsed.tunnel {
            handoff.hold()?;
        }
        Ok::<_, wasm_direct_core::error::Error>(serde_json::to_string(&parsed)?)
    })();
    held.unwrap_or(adoption)
}

pub(crate) async fn serve(
    settings: Settings,
    runtime: wasm_direct_core::RuntimeBuilder,
    #[cfg(any(windows, target_os = "linux"))]
    listener: wasm_direct_core::fd::OwnedFd,
    #[cfg(feature = "lifecycle")] updates: Option<crate::update::Updates>,
    #[cfg(all(
        any(windows, target_os = "linux", target_os = "macos"),
        feature = "lifecycle"
    ))]
    adoption: Option<String>,
) -> Result<()> {
    // 교시: "wasm-direct-core task spawn + pipe2 로"
    serve_owned(
        settings,
        runtime,
        #[cfg(any(windows, target_os = "linux"))]
        listener,
        #[cfg(feature = "lifecycle")]
        updates,
        #[cfg(all(
            any(windows, target_os = "linux", target_os = "macos"),
            feature = "lifecycle"
        ))]
        adoption,
    )
    .await
}

async fn serve_owned(
    mut settings: Settings,
    runtime: wasm_direct_core::RuntimeBuilder,
    #[cfg(any(windows, target_os = "linux"))]
    listener: wasm_direct_core::fd::OwnedFd,
    #[cfg(feature = "lifecycle")] updates: Option<crate::update::Updates>,
    #[cfg(all(
        any(windows, target_os = "linux", target_os = "macos"),
        feature = "lifecycle"
    ))]
    adoption: Option<String>,
) -> Result<()> {
    builtins::fs::mkdir(&native_path(&settings.state)?, 0o700, true).await?;
    // 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그
    // 파일밖에 없어야 한다."
    // The resident store lives in memory on every OS, so the settings file
    // and the log files stay the only files a resident writes.
    let memory_work = {
        let (filesystem, work) = wasm_direct_fs::Filesystem::memory().await?;
        settings.filesystem = filesystem;
        work
    };
    cfg_select! {
        unix => {
            crate::platform::owner_permissions(&settings, &settings.state)
                .await?;
        }
        _ => {}
    }
    let preferences = settings
        .preferences
        .as_ref()
        .ok_or(ErrorKind::NotConnected)?;
    let identity = crate::task::initialize(
        settings.diagnostics.as_ref(),
        relay::Identity::load(&settings),
    )
    .await?;
    let mut ledger = crate::task::initialize(
        settings.diagnostics.as_ref(),
        Ledger::load(preferences),
    )
    .await?;
    // 교시: "부팅 시 마운트 등 컨트롤러 생애주기를 벗어나는 일관성은
    // 내가 추후 원칙과 작업방법을 교시할 것이다."
    #[cfg(feature = "filesystem")]
    for document in ledger.documents.values_mut() {
        document.mounts.clear();
    }
    let (ledger, ledger_work) = crate::ledger::Owner::open(
        ledger,
        preferences.clone(),
        settings.diagnostics.clone(),
    )
    .await?;
    let (peer, peer_server) = if settings.subsystems.filesystem()
        || settings.subsystems.desktop()
        || settings.subsystems.vpn()
    {
        let (peer, server) = crate::peer::Listener::bind().await?;
        (Some(peer), Some(server))
    } else {
        (None, None)
    };
    let (wake, wake_work) = wake::Wake::open(settings.shutdown.clone()).await?;
    let (catalog, catalog_work) =
        catalog::Catalog::open(settings.config.drivers.clone()).await?;
    #[cfg(any(feature = "filesystem", feature = "desktop"))]
    let roots_work =
        if settings.subsystems.filesystem() || settings.subsystems.desktop() {
            let (roots, work) = crate::files::Roots::open(
                native_path(&settings.state.join(consts::RUNTIME_DIRECTORY))?
                    .to_string(),
            )
            .await?;
            settings.file_roots = Some(roots);
            Some(work)
        } else {
            None
        };
    #[cfg(feature = "desktop")]
    let clipboard_work = if settings.subsystems.desktop() {
        let (clipboard, work) = crate::clipboard::Owner::open().await?;
        settings.clipboard = Some(clipboard);
        Some(work)
    } else {
        None
    };
    let (requests, request_commands) = requests::Requests::open().await?;
    let (enrollments, enrollment_commands) =
        enrollments::Enrollments::open().await?;
    let (workspace, workspace_commands) = workspace::Workspace::open().await?;
    // 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
    // 서브시스템이기도 하다."
    #[cfg(all(any(target_os = "linux", windows), feature = "routing"))]
    let (routing, routing_work) = if settings.subsystems.routing() {
        let (routing, work) = crate::task::initialize(
            settings.diagnostics.as_ref(),
            crate::routing::Owner::open(&settings, identity.id.clone()),
        )
        .await?;
        (Some(routing), Some(work))
    } else {
        (None, None)
    };
    #[cfg(feature = "accounts")]
    let (accounts, accounts_work) = if settings.subsystems.accounts() {
        let (accounts, work) = crate::task::initialize(
            settings.diagnostics.as_ref(),
            crate::accounts::Accounts::open(&settings),
        )
        .await?;
        (Some(accounts), Some(work))
    } else {
        (None, None)
    };
    #[cfg(feature = "desktop")]
    let (desktop_http, desktop_http_work) = if settings.subsystems.desktop() {
        let (sessions, work) = crate::desktop::http::Sessions::open().await?;
        (Some(sessions), Some(work))
    } else {
        (None, None)
    };
    #[cfg(feature = "desktop")]
    let (desktops, desktop_work) = if settings.subsystems.desktop() {
        let (sessions, work) = crate::task::initialize(
            settings.diagnostics.as_ref(),
            crate::desktop::Sessions::open(&settings),
        )
        .await?;
        (Some(sessions), Some(work))
    } else {
        (None, None)
    };
    #[cfg(all(feature = "desktop", any(target_os = "linux", windows)))]
    let (exports, exports_work) = if settings.subsystems.desktop() {
        let (exports, work) = crate::task::initialize(
            settings.diagnostics.as_ref(),
            crate::desktop::export::Exports::open(
                settings.clone(),
                runtime.clone(),
            ),
        )
        .await?;
        (Some(exports), Some(work))
    } else {
        (None, None)
    };
    #[cfg(feature = "inventory")]
    let (scanner, scanner_work) = if settings.subsystems.inventory() {
        let (scanner, work) = crate::task::initialize(
            settings.diagnostics.as_ref(),
            discovery::Scanner::open(settings.clone()),
        )
        .await?;
        (Some(scanner), Some(work))
    } else {
        (None, None)
    };
    #[cfg(feature = "filesystem")]
    let (mounts, mount_commands) = if settings.subsystems.filesystem() {
        let (mounts, commands) = mounts::Mounts::open().await?;
        (Some(mounts), Some(commands))
    } else {
        (None, None)
    };
    #[cfg(feature = "inventory")]
    let (telemetry, telemetry_work) = if settings.subsystems.inventory() {
        let (sampler, work) = crate::task::initialize(
            settings.diagnostics.as_ref(),
            crate::telemetry::Sampler::open(settings.clone()),
        )
        .await?;
        (Some(sampler), Some(work))
    } else {
        (None, None)
    };
    // 교시: "명시적으로 특정 서브시스템만 활성화하는 방식"
    #[cfg(feature = "relay")]
    let (reporting, reporting_work) = if settings.subsystems.relay() {
        let (reporting, work) = relay::Progress::open(settings.clone()).await?;
        (Some(reporting), Some(work))
    } else {
        (None, None)
    };
    #[cfg(feature = "relay")]
    let (tunnels, tunnels_work) = if settings.subsystems.relay() {
        let (tunnels, work) = relay::tunnel::Tunnels::open(
            settings.clone(),
            identity.clone(),
            ledger.clone(),
        )
        .await?;
        #[cfg(feature = "accounts")]
        let linked = if settings.subsystems.accounts() {
            Some(
                settings
                    .preferences
                    .as_ref()
                    .ok_or(ErrorKind::NotConnected)?
                    .read(|state| {
                        Ok(state
                            .federation
                            .links
                            .iter()
                            .map(|link| link.user.sub.clone())
                            .collect::<Vec<_>>())
                    })
                    .await?,
            )
        } else {
            None
        };
        let users = ledger
            .read(move |ledger| {
                Ok(ledger
                    .relay_bindings
                    .keys()
                    .filter(|subject| {
                        cfg_select! {
                            feature = "accounts" => linked
                                .as_ref()
                                .is_none_or(|linked| linked.contains(subject)),
                            _ => {{
                                let _ = subject;
                                true
                            }}
                        }
                    })
                    .map(|subject| wasm_direct_console::User {
                        sub: subject.clone(),
                        ..Default::default()
                    })
                    .collect::<Vec<_>>())
            })
            .await?;
        for user in users {
            tunnels.bind(user, String::new()).await?;
        }
        (Some(tunnels), Some(work))
    } else {
        (None, None)
    };
    let state = Rc::new(State {
        #[cfg(all(any(target_os = "linux", windows), feature = "routing"))]
        routing,
        peer,
        peers: crate::peer::Connections::default(),
        #[cfg(feature = "vpn")]
        vpn: if settings.subsystems.vpn() {
            Some(crate::vpn::Sessions::new().await?)
        } else {
            None
        },
        identity,
        #[cfg(feature = "relay")]
        reporting,
        #[cfg(feature = "inventory")]
        telemetry,
        #[cfg(feature = "inventory")]
        scanner,
        catalog,
        workspace,
        #[cfg(feature = "lifecycle")]
        updates,
        enrollments,
        requests,
        wake,
        ledger,
        #[cfg(feature = "relay")]
        tunnels,
        #[cfg(feature = "filesystem")]
        files: if settings.subsystems.filesystem() {
            Some(crate::filesystem::Sessions::new(runtime).await?)
        } else {
            None
        },
        #[cfg(feature = "desktop")]
        desktops,
        #[cfg(feature = "desktop")]
        desktop_http,
        #[cfg(feature = "modec")]
        channels: if settings.subsystems.modec() {
            Some(crate::modec::Sessions::open().await?)
        } else {
            None
        },
        #[cfg(all(feature = "desktop", any(target_os = "linux", windows)))]
        exports,
        #[cfg(feature = "filesystem")]
        mounts,
        settings,
        #[cfg(feature = "accounts")]
        accounts,
        #[cfg(feature = "lifecycle-trace")]
        routes: Default::default(),
    });
    #[cfg(feature = "filesystem")]
    let mount_work = match mount_commands {
        Some(commands) => Some(commands.start(state.clone()).await?),
        None => None,
    };
    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    // The handed mounts belong to this resident before its listener accepts
    // their drivers' reconnection.
    #[cfg(all(
        any(windows, target_os = "linux", target_os = "macos"),
        feature = "lifecycle",
        feature = "filesystem"
    ))]
    let peers = match adoption {
        Some(adoption) => match state.adopt(&adoption).await {
            Ok(peers) => peers,
            Err(error) => {
                if let Some(diagnostics) = &state.settings.diagnostics {
                    let _ = diagnostics
                        .write(
                            crate::platform::DiagnosticLevel::Error,
                            format_args!("controller adoption: {error}"),
                        )
                        .await;
                }
                Vec::new()
            }
        },
        None => Vec::new(),
    };
    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    // The handed tunnel peers and every live controller of the account
    // connect while this resident starts.
    #[cfg(all(
        any(windows, target_os = "linux", target_os = "macos"),
        feature = "lifecycle",
        feature = "filesystem",
        feature = "vpn",
        feature = "relay"
    ))]
    let reconnection = Some({
        let state = state.clone();
        spawn_local(async move {
            if let Err(error) = state.reconnect(peers).await
                && let Some(diagnostics) = &state.settings.diagnostics
            {
                let _ = diagnostics
                    .write(
                        crate::platform::DiagnosticLevel::Error,
                        format_args!("controller VPN handoff: {error}"),
                    )
                    .await;
            }
        })
    });
    cfg_select! {
        all(
            any(windows, target_os = "linux", target_os = "macos"),
            feature = "lifecycle",
            not(feature = "filesystem")
        ) => {
            let _ = adoption;
        }
        _ => {}
    }
    let request_work = request_commands.start(state.clone()).await?;
    let enrollment_work = enrollment_commands.start(state.clone()).await?;
    let workspace_work = workspace_commands.start(state.clone()).await?;
    #[cfg(feature = "inventory")]
    let sampling = if state.settings.subsystems.inventory() {
        let sampled = state.clone();
        let work = spawn_local(async move {
            // Start the two counter readings with the daemon. Registration uses
            // the same sampler while local requests run on their own eDMA
            // works.
            if let Err(error) = sampled.sample().await {
                relay::trace(format_args!("initial counters: {error}"));
            }
        });
        Some(work)
    } else {
        None
    };
    #[cfg(feature = "modec")]
    let restoring = if state.settings.subsystems.modec() {
        let restored = state.clone();
        let work = wasm_direct_core::future::spawn_local(async move {
            // 교시: "응답체계, 채널 등 모든 것은 추가, 수정 등 사용자가 직접
            // 관리하는 일이 전혀 없어야 한다고 했다."
            while !restored.settings.shutdown.stopped().await.unwrap_or(true) {
                let result = async {
                    let owners = restored
                        .ledger
                        .read(|ledger| {
                            Ok(ledger
                                .documents
                                .keys()
                                .cloned()
                                .collect::<Vec<_>>())
                        })
                        .await?;
                    let settings = restored.configured(None, false).await?;
                    restored
                        .channels
                        .as_ref()
                        .unwrap()
                        .restore(&settings, &owners)
                        .await
                }
                .await;
                if let Err(error) = result {
                    crate::relay::trace(format_args!(
                        "channel restore: {error}"
                    ));
                }
                if crate::time::delay(Duration::from_secs(1)).await.is_err() {
                    break;
                }
            }
        });
        Some(work)
    } else {
        None
    };
    // 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
    // 서브시스템이기도 하다."
    // The dedicated HTTP task creates and consumes its multishot accept CQ.
    let handlers = state.clone();
    let server = async move {
        let mut server: HttpServer<StaticHttpRouter> = cfg_select! {
            any(windows, target_os = "linux") => {
                HttpServer::from_bound_socket(
                    listener,
                    crate::consts::LISTEN_BACKLOG,
                    StaticHttpRouter::default(),
                )
                .await?
            }
            _ => {
                HttpServer::bind(
                    handlers.settings.listen,
                    crate::consts::LISTEN_BACKLOG,
                )
                .await?
            }
        };
        server.register(
            0,
            HttpRoutePattern::from_static(r"^/(v1/[^?]*|healthz)$"),
            move || {
                let handlers = handlers.clone();
                Some(move |request| {
                    crate::http::request(handle(handlers.clone(), request))
                })
            },
        );
        Ok(server)
    };
    let reports = cfg_select! {
        feature = "relay" => {
            if state.settings.subsystems.relay() {
                futures::future::Either::Left(crate::task::run(bridge(
                    state.clone(),
                )))
            } else {
                futures::future::Either::Right(core::future::pending::<
                    Result<()>,
                >())
            }
        }
        _ => core::future::pending::<Result<()>>(),
    };
    let supervision = crate::task::run(supervise(state.clone()));
    let collection = cfg_select! {
        feature = "desktop" => {
            if state.settings.subsystems.desktop() {
                let collecting = state.clone();
                futures::future::Either::Left(crate::task::run(async move {
                    crate::clipboard::maintain(&collecting.settings).await
                }))
            } else {
                futures::future::Either::Right(core::future::pending::<
                    Result<()>,
                >())
            }
        }
        _ => core::future::pending::<Result<()>>(),
    };
    let reports = reports.fuse();
    let supervision = supervision.fuse();
    let collection = collection.fuse();
    futures::pin_mut!(reports, supervision, collection);
    let (local_connections, local_work) =
        crate::http::Connections::open(server, false).await?;
    let (peer_connections, peer_work) = match peer_server {
        Some(server) => {
            // 교시: "로컬이든 원격이든 리소스에 대한 모든 접근은 로컬
            // 컨트롤러를 통해야 한다."
            let handlers = state.clone();
            let server = async move {
                let mut server = server.await?;
                server.register(
                    0,
                    HttpRoutePattern::from_static(r"^/(peer/[^/]+|v1/[^?]*)$"),
                    move || {
                        let handlers = handlers.clone();
                        Some(move |request| {
                            crate::http::request(handle_peer(
                                handlers.clone(),
                                request,
                            ))
                        })
                    },
                );
                Ok(server)
            };
            let (connections, work) =
                crate::http::Connections::open(server, true).await?;
            (Some(connections), Some(work))
        }
        None => (None, None),
    };
    let closing = async {
        // 교시: "트레이 메뉴는 \"Open\" (콘솔 열기), \"About\", \"Stop\" 을
        // 순서대로 두어야 한다."
        // 교시: "파일 마운트, VPN 등 일체는 컨트롤러 종료 시 자동으로
        // 제거되도록 하라."
        // The HTTP owner receives Stop directly on its eDMA queue while
        // background owners retain their admitted operations through
        // completion.
        let stop = state.settings.shutdown.watch().await?;
        let (answer, closed, peer_closed, stopped, successor, handed) = {
            let service = local_connections.next().fuse();
            let requested = stop.wait().fuse();
            let peers = async {
                match &peer_connections {
                    Some(peers) => peers.next().await,
                    None => core::future::pending().await,
                }
            }
            .fuse();
            futures::pin_mut!(service, peers, requested);
            let answer = futures::select! {
                answer = requested => { phase!(state.settings.shutdown, "stop requested"); answer },
                answer = service => { phase!(state.settings.shutdown, "local HTTP ended"); answer },
                answer = peers => { phase!(state.settings.shutdown, "peer HTTP ended"); answer },
                answer = reports => { phase!(state.settings.shutdown, "reports ended"); answer },
                answer = supervision => { phase!(state.settings.shutdown, "supervision ended"); answer },
                answer = collection => { phase!(state.settings.shutdown, "collection ended"); answer },
            };
            // 교시: "여러 작업이 동시에 닥쳐 바쁠 땐 스케줄러가 자동으로
            // busy-poll 을 하므로"
            // The close of the resident runs every later turn at once.
            crate::http::closing();
            // 교시: "직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
            #[cfg(feature = "lifecycle-trace")]
            {
                let message = format!("controller close result: {answer:?}\n");
                let _ = builtins::pipe::write(
                    message.as_bytes(),
                    2,
                    message.len() as u64,
                    false,
                )
                .await;
            }
            let stopped = crate::task::observe(
                state.settings.diagnostics.as_ref(),
                consts::STOP_PUBLICATION,
                state.settings.shutdown.request(),
            )
            .await;
            // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만
            // 가능하고, 예외는 없다."
            // Settle the submitted stop wait before releasing its descriptor.
            if !futures::future::FusedFuture::is_terminated(&requested)
                && stop.release().await.is_ok()
            {
                let _ = requested.await;
            }
            // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로
            // 컨트롤러를 무중단 배포하라."
            // A release that changes the resident executable names its
            // successor; this stop then hands the mounts over in place of
            // removing them.
            let successor: Option<String> = cfg_select! {
                all(
                    any(windows, target_os = "linux", target_os = "macos"),
                    feature = "lifecycle"
                ) => match &state.updates {
                    Some(updates) => updates
                        .read()
                        .await
                        .ok()
                        .and_then(|release| release.successor),
                    None => None,
                },
                _ => None,
            };
            // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
            // 끊기지 않게 하는 것을 포함한다."
            // A Windows or Linux resident answers its local HTTP through the
            // handover and seals it once its successor runs, so the
            // successor claims the released listener at once; a macOS
            // successor takes this process in place after the seal.
            let handed: Result<()> = cfg_select! {
                all(any(windows, target_os = "linux"), feature = "lifecycle") => {
                    match &successor {
                        Some(program) => {
                            phase!(state.settings.shutdown, "successor");
                            state.succeed(program).await
                        }
                        None => Ok(()),
                    }
                }
                _ => Ok(()),
            };
            phase!(state.settings.shutdown, "server");
            let closed = crate::task::observe(
                state.settings.diagnostics.as_ref(),
                consts::LOCAL_HTTP_STOP,
                local_connections.seal(),
            )
            .await;
            let peer_closed = match &peer_connections {
                Some(peers) => {
                    crate::task::observe(
                        state.settings.diagnostics.as_ref(),
                        consts::PEER_HTTP_STOP,
                        peers.seal(),
                    )
                    .await
                }
                None => Ok(()),
            };
            if !futures::future::FusedFuture::is_terminated(&service) {
                let _ = service.await;
            }
            if peer_connections.is_some()
                && !futures::future::FusedFuture::is_terminated(&peers)
            {
                let _ = peers.await;
            }
            (answer, closed, peer_closed, stopped?, successor, handed)
        };
        let mut owners_closed = stop.close().await.and(handed);
        // 교시: "파일 마운트, VPN 등 일체는 컨트롤러 종료 시 자동으로
        // 제거되도록 하라."
        // 교시: "탐색기에서 꺼내기 작동 되지도 않네?"
        // Mount drivers finish their queues while every accepted connection
        // and owner remains open, before any other owner can delay the stop.
        phase!(state.settings.shutdown, "mounts");
        // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로
        // 컨트롤러를 무중단 배포하라."
        // launchd keeps the process it started, so a macOS successor takes
        // this resident's process in place after the local HTTP seal.
        #[cfg(all(target_os = "macos", feature = "lifecycle"))]
        if let Some(program) = &successor {
            phase!(state.settings.shutdown, "successor");
            owners_closed = owners_closed.and(state.succeed(program).await);
        }
        #[cfg(feature = "filesystem")]
        if let (Some(mounts), Some(work)) = (&state.mounts, mount_work) {
            if successor.is_none() {
                owners_closed = owners_closed.and(mounts.close().await);
            }
            owners_closed = owners_closed.and(work.busy_join().await);
        }
        phase!(state.settings.shutdown, "registrations");
        #[cfg(feature = "relay")]
        if let (Some(tunnels), Some(work)) = (state.tunnels, tunnels_work) {
            owners_closed = owners_closed.and(tunnels.close().await);
            owners_closed = owners_closed.and(work.busy_join().await);
        }
        // Release first-report answers while their HTTP request owners live.
        owners_closed = owners_closed.and(state.enrollments.cancel().await);
        phase!(state.settings.shutdown, "accounts");
        #[cfg(feature = "accounts")]
        if let (Some(accounts), Some(work)) = (&state.accounts, accounts_work) {
            owners_closed = owners_closed.and(accounts.close().await);
            owners_closed = owners_closed.and(work.busy_join().await);
        }
        // Each loop owns its submitted eDMA slots. Signal shutdown and settle
        // both works before releasing the ledger, mounts or runtime.
        phase!(state.settings.shutdown, "reports");
        if state.settings.subsystems.relay()
            && !futures::future::FusedFuture::is_terminated(&reports)
        {
            let _ = reports.await;
        }
        phase!(state.settings.shutdown, "enrollments");
        owners_closed = owners_closed.and(state.enrollments.close().await);
        owners_closed = owners_closed.and(enrollment_work.busy_join().await);
        phase!(state.settings.shutdown, "reporting");
        #[cfg(feature = "relay")]
        if let (Some(reporting), Some(work)) =
            (&state.reporting, reporting_work)
        {
            owners_closed = owners_closed.and(reporting.close().await);
            owners_closed = owners_closed.and(work.busy_join().await);
        }
        phase!(state.settings.shutdown, "wake");
        owners_closed = owners_closed.and(state.wake.close().await);
        owners_closed = owners_closed.and(wake_work.busy_join().await);
        phase!(state.settings.shutdown, "supervision");
        if !futures::future::FusedFuture::is_terminated(&supervision) {
            let _ = supervision.await;
        }
        phase!(state.settings.shutdown, "collection");
        if state.settings.subsystems.desktop()
            && !futures::future::FusedFuture::is_terminated(&collection)
        {
            let _ = collection.await;
        }
        phase!(state.settings.shutdown, "channels");
        #[cfg(feature = "modec")]
        if let Some(channels) = &state.channels {
            channels.close().await;
        }
        #[cfg(feature = "modec")]
        if let Some(restoring) = restoring {
            phase!(state.settings.shutdown, "restoring");
            restoring.await;
        }
        #[cfg(feature = "inventory")]
        if let Some(sampling) = sampling {
            phase!(state.settings.shutdown, "sampling");
            sampling.await;
        }
        #[cfg(all(
            windows,
            feature = "lifecycle",
            feature = "filesystem",
            feature = "vpn",
            feature = "relay"
        ))]
        if let Some(reconnection) = reconnection {
            phase!(state.settings.shutdown, "reconnection");
            reconnection.await;
        }
        #[cfg(feature = "inventory")]
        if let (Some(sampler), Some(work)) = (&state.telemetry, telemetry_work)
        {
            owners_closed = owners_closed.and(sampler.close().await);
            owners_closed = owners_closed.and(work.busy_join().await);
        }
        #[cfg(feature = "desktop")]
        if let (Some(http), Some(desktops)) =
            (&state.desktop_http, &state.desktops)
        {
            phase!(state.settings.shutdown, "desktop sessions");
            owners_closed = owners_closed.and(http.close().await);
            owners_closed = owners_closed.and(desktops.close().await);
            if let Some(work) = desktop_work {
                owners_closed = owners_closed.and(work.busy_join().await);
            }
        }
        #[cfg(feature = "filesystem")]
        if let Some(files) = &state.files {
            phase!(state.settings.shutdown, "file sessions");
            files.close().await;
        }
        // 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시 홀펀칭해
        // 고성능 VPN 을 뚫어 사용하라고 했다."
        // Remote filesystem queues finish before their tunnel is closed.
        // A Windows successor received the tunnel peers, and succeed()
        // closed the tunnel owner once it started. A Linux successor holds
        // the tunnel namespace, so this resident leaves its devices to it; a
        // Linux resident without a successor closes its tunnel here, after
        // supervision and collection end.
        #[cfg(feature = "vpn")]
        let tunnel_open = cfg_select! {
            windows => successor.is_none(),
            _ => true,
        };
        #[cfg(feature = "vpn")]
        if let Some(vpn) = &state.vpn
            && tunnel_open
        {
            cfg_select! {
                all(target_os = "linux", feature = "lifecycle") => {
                    if successor.is_some() {
                        vpn.leave().await;
                    } else {
                        vpn.close().await;
                    }
                }
                _ => {
                    vpn.close().await;
                }
            }
        }
        phase!(state.settings.shutdown, "HTTP connections");
        #[cfg(feature = "lifecycle-trace")]
        {
            use wasm_direct_core::primitive::U64Primitive;
            let labels = state
                .routes
                .borrow()
                .1
                .values()
                .cloned()
                .collect::<Vec<_>>();
            for label in labels {
                let line = format!("controller close: open route {label}\n");
                let _ = builtins::pipe::write(
                    line.as_bytes(),
                    2,
                    line.len().to_u64(),
                    false,
                )
                .await;
            }
        }
        let local_closed = local_connections.close().await;
        // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야
        // 한다."
        // The request owner answers every route of the open HTTP connections
        // and ends each admitted operation at the stop, so it closes after
        // those connections.
        phase!(state.settings.shutdown, "requests");
        let requests_closed = state.requests.close().await;
        let requests_joined = request_work.busy_join().await;
        #[cfg(all(any(target_os = "linux", windows), feature = "routing"))]
        if let (Some(routing), Some(work)) = (&state.routing, routing_work) {
            owners_closed = owners_closed.and(routing.close().await);
            owners_closed = owners_closed.and(work.busy_join().await);
        }
        phase!(state.settings.shutdown, "peer HTTP close");
        let peers_closed = match peer_connections {
            Some(peers) => peers.close().await,
            None => Ok(()),
        };
        #[cfg(feature = "desktop")]
        if let (Some(http), Some(work)) =
            (&state.desktop_http, desktop_http_work)
        {
            phase!(state.settings.shutdown, "desktop HTTP stop");
            owners_closed = owners_closed.and(http.stop().await);
            phase!(state.settings.shutdown, "desktop HTTP work");
            owners_closed = owners_closed.and(work.busy_join().await);
        }
        #[cfg(all(feature = "desktop", any(target_os = "linux", windows)))]
        if let (Some(exports), Some(work)) = (&state.exports, exports_work) {
            phase!(state.settings.shutdown, "exports");
            owners_closed = owners_closed.and(exports.close().await);
            owners_closed = owners_closed.and(work.busy_join().await);
        }
        #[cfg(feature = "desktop")]
        if let (Some(clipboard), Some(work)) =
            (&state.settings.clipboard, clipboard_work)
        {
            owners_closed = owners_closed.and(clipboard.close().await);
            owners_closed = owners_closed.and(work.busy_join().await);
        }
        #[cfg(any(feature = "filesystem", feature = "desktop"))]
        if let (Some(roots), Some(work)) =
            (&state.settings.file_roots, roots_work)
        {
            owners_closed = owners_closed.and(roots.close().await);
            owners_closed = owners_closed.and(work.busy_join().await);
        }
        owners_closed = owners_closed.and(state.catalog.close().await);
        owners_closed = owners_closed.and(catalog_work.busy_join().await);
        owners_closed = owners_closed.and(state.workspace.close().await);
        owners_closed = owners_closed.and(workspace_work.busy_join().await);
        #[cfg(feature = "inventory")]
        if let (Some(scanner), Some(work)) = (&state.scanner, scanner_work) {
            owners_closed = owners_closed.and(scanner.close().await);
            for work in work {
                owners_closed = owners_closed.and(work.busy_join().await);
            }
        }
        phase!(state.settings.shutdown, "ledger");
        owners_closed = owners_closed.and(state.ledger.close().await);
        owners_closed = owners_closed.and(ledger_work.busy_join().await);
        owners_closed =
            owners_closed.and(state.settings.filesystem.close_memory().await);
        owners_closed = owners_closed.and(memory_work.busy_join().await);
        phase!(state.settings.shutdown, "complete");
        if stopped {
            closed
                .and(peer_closed)
                .and(local_closed)
                .and(peers_closed)
                .and(requests_closed)
                .and(requests_joined)
                .and(owners_closed)
        } else {
            answer
                .and(closed)
                .and(peer_closed)
                .and(local_closed)
                .and(peers_closed)
                .and(requests_closed)
                .and(requests_joined)
                .and(owners_closed)
        }
    };
    // 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
    // 서브시스템이기도 하다."
    // HTTP owners execute independently and publish completion before join.
    let answer = closing.await;
    let local = local_work.busy_join().await;
    phase!(state.settings.shutdown, "local joined");
    let peer = match peer_work {
        Some(work) => work.busy_join().await,
        None => Ok(()),
    };
    phase!(state.settings.shutdown, "peer joined");
    answer.and(local).and(peer)
}
