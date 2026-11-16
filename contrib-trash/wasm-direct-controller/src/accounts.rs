//! One eDMA owner serves local provider registration and federated accounts.
mod consts;
#[cfg(all(windows, feature = "lifecycle"))]
pub(crate) mod implementation;

use crate::task::{LocalJoinHandle, spawn_local};
use crate::{Settings, configuration};
use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    vec::Vec,
};
use serde_json::{Value, json};
use wasm_direct_console::{
    User, auth,
    oidc::{self, Link, Provider, Registration},
};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::RawFd,
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

#[cfg(feature = "relay")]
pub(crate) use consts::RELAY;
pub(crate) use consts::{PATH, PREFIX, PREPARE_SHARE};

#[derive(Clone)]
pub(crate) struct Accounts {
    commands: TypedTx<Command, RawFd>,
}

// 교시: "오직 로컬 컨트롤러 제어만 가능하다."
// The HTTP listener supplies local identity only for its own console origin.
pub(crate) struct Authentication {
    pub accounts: Accounts,
    pub local: Option<User>,
}

impl Authentication {
    pub(crate) async fn authenticate(&self, token: &str) -> Result<User> {
        if token.is_empty()
            && let Some(user) = &self.local
        {
            return Ok(user.clone());
        }
        self.accounts
            .authenticate(token)
            .await?
            .ok_or_else(|| ErrorKind::PermissionDenied.into())
    }
}

enum Command {
    Authenticate(String, TypedTx<Result<Option<User>>>),
    Request {
        local: bool,
        user: User,
        path: String,
        method: String,
        body: Vec<u8>,
        reply: TypedTx<Result<Value>>,
    },
    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야
    // 한다."
    // A finished operation task returns the keys it read and the session it
    // admitted to this owner's caches.
    Cached {
        keys: BTreeMap<String, (i64, Vec<auth::Key>)>,
        session: Option<(String, (i64, User))>,
    },
    Close(TypedTx<bool>),
}

#[derive(Clone)]
struct Owner<P = configuration::Owner> {
    preferences: P,
    controller: String,
    origin: String,
    keys: BTreeMap<String, (i64, Vec<auth::Key>)>,
    sessions: BTreeMap<String, (i64, User)>,
}

// 교시: "TTL 은 발급자가 옵션값으로 매번 지정하는 소프트리밋과 배포 시의
// 환경변수로 강제하는 하드리밋으로 구분한다."
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Share {
    // 교시: "익명링크: 다른 URL 로 리디렉션."
    destination: String,
    ttl_seconds: Option<u64>,
}

// 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는
// 식으로 작업 큐를 구성해 처리해야 한다."
#[derive(serde::Deserialize, serde::Serialize)]
struct Publication {
    origin: String,
    provider: Provider,
    share: Share,
}

pub(crate) fn is_share(path: &str, method: &str) -> bool {
    method == consts::POST && share_id(path).is_some()
}

fn share_id(path: &str) -> Option<&str> {
    path.strip_prefix(consts::PROVIDER)
        .and_then(|value| value.strip_suffix(consts::SHARE))
}

impl Publication {
    async fn execute(self) -> Result<Value> {
        oidc::share(
            &self.origin,
            &self.share.destination,
            &self.provider,
            self.share.ttl_seconds,
        )
        .await
    }
}

// 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
// The account owner has returned its provider snapshot before this task
// waits for the link service. Account reads keep their own live queue.
pub(crate) async fn publish(value: Value) -> Result<Value> {
    let publication: Publication = serde_json::from_value(value)?;
    crate::task::run(publication.execute()).await
}

#[cfg(feature = "relay")]
#[derive(serde::Deserialize)]
struct Relay {
    subject: String,
    token: String,
    lease: String,
}

impl Accounts {
    // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
    // wasm-direct-core task spawn + pipe2 로"
    pub(crate) async fn open(
        settings: &Settings,
    ) -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        let owner = Owner {
            preferences: settings
                .preferences
                .clone()
                .ok_or(ErrorKind::NotConnected)?,
            // 교시: "고유 UUID 를 지원하는 경우 그 값을 그대로 사용하고"
            controller: cfg_select! {
                any(target_os = "linux", target_os = "macos") => {
                    crate::platform::machine_uuid().await
                }
                _ => crate::platform::machine_id().await,
            },
            origin: settings.config.anonymous_link_origin.clone(),
            keys: BTreeMap::new(),
            sessions: BTreeMap::new(),
        };
        let processes = settings.processes.clone();
        let (commands, work) =
            crate::task::owner(consts::REQUESTS, move |commands| {
                run(owner, commands, processes)
            })
            .await?;
        Ok((Self { commands }, work))
    }

    async fn submit<T: Send + Unpin>(
        &self,
        command: impl FnOnce(TypedTx<T>) -> Command,
    ) -> Result<T> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let answer = match self.commands.send(command(reply.tx)).await {
            Ok(()) => crate::task::receive(&reply.rx).await,
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        let value = answer?;
        closed?;
        Ok(value)
    }

    pub(crate) async fn authenticate(
        &self,
        token: &str,
    ) -> Result<Option<User>> {
        self.submit(|reply| Command::Authenticate(token.into(), reply))
            .await?
    }

    pub(crate) async fn request(
        &self,
        local: bool,
        user: &User,
        path: &str,
        method: &str,
        body: &[u8],
    ) -> Result<Value> {
        let share = is_share(path, method);
        let method = if share { PREPARE_SHARE } else { method };
        let value = self
            .submit(|reply| Command::Request {
                local,
                user: user.clone(),
                path: path.into(),
                method: method.into(),
                body: body.into(),
                reply,
            })
            .await??;
        if share {
            publish(value).await
        } else {
            Ok(value)
        }
    }

    pub(crate) async fn close(&self) -> Result<()> {
        self.submit(Command::Close).await.map(|_| ())
    }
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
// 끊기지 않게 하는 것을 포함한다."
// Account algorithms also run over an owned snapshot inside the selected DLL.
trait Preferences {
    async fn read<T: Send + Unpin + 'static>(
        &self,
        function: impl FnOnce(&configuration::Resident) -> Result<T>
        + Send
        + 'static,
    ) -> Result<T>;

    async fn change<T: Send + Unpin + 'static>(
        &mut self,
        function: impl FnOnce(&mut configuration::Resident) -> Result<T>
        + Send
        + 'static,
    ) -> Result<T>;
}

impl Preferences for configuration::Owner {
    async fn read<T: Send + Unpin + 'static>(
        &self,
        function: impl FnOnce(&configuration::Resident) -> Result<T>
        + Send
        + 'static,
    ) -> Result<T> {
        configuration::Owner::read(self, function).await
    }

    async fn change<T: Send + Unpin + 'static>(
        &mut self,
        function: impl FnOnce(&mut configuration::Resident) -> Result<T>
        + Send
        + 'static,
    ) -> Result<T> {
        configuration::Owner::change(self, function).await
    }
}

impl<P: Preferences> Owner<P> {
    async fn account(
        &mut self,
        provider: &Provider,
        token: &str,
    ) -> Result<User> {
        let now = builtins::clock::wall_clock_now().await?.as_second();
        let stale =
            self.keys
                .get(&provider.provider_id)
                .is_none_or(|(fetched, _)| {
                    now < *fetched || now - *fetched >= consts::KEYS_SECONDS
                });
        // 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
        // Every provider round trip of this account ends at one deadline, so
        // a stalled provider answers this caller and releases its socket.
        let deadline = crate::peer::Deadline {
            at: crate::tool::now_ms()
                .await
                .saturating_add(consts::PROVIDER_MS),
        };
        if stale {
            // 교시: "모든 기능, 분기, 예외 처리는 항상 '작동이 되어야 하는
            // 상황'을 원칙으로 하며"
            // A failed refetch keeps the cached keys of this provider.
            let keys = match provider.keys(&deadline).await {
                Ok(keys) => keys,
                Err(error) => {
                    self.keys.remove(&provider.provider_id).ok_or(error)?.1
                }
            };
            self.keys.insert(provider.provider_id.clone(), (now, keys));
        }
        let keys = &self.keys[&provider.provider_id].1;
        match provider.authenticate(token, keys, now) {
            Ok(user) => Ok(user),
            Err(error) => {
                // A signing-key rotation refreshes discovery within this owner.
                let keys = provider.keys(&deadline).await?;
                let user = provider
                    .authenticate(token, &keys, now)
                    .map_err(|_| error)?;
                self.keys.insert(provider.provider_id.clone(), (now, keys));
                Ok(user)
            }
        }
    }

    async fn authenticate(&mut self, token: &str) -> Result<Option<User>> {
        if token.len() > consts::TOKEN_BYTES {
            return Err(ErrorKind::PermissionDenied.into());
        }
        let now = builtins::clock::wall_clock_now().await?.as_second();
        self.sessions.retain(|_, (expires, _)| *expires > now);
        if let Some((expires, user)) = self.sessions.get(token)
            && *expires != consts::RELAY_OWNER_EXPIRY
        {
            return Ok(Some(user.clone()));
        }
        // 교시: "token 이 일치하면 동일한 사용자 접근으로 간주한다."
        // A bearer outside the sessions authenticates through its JWT claims;
        // every other form answers PermissionDenied.
        let claims =
            oidc::claims(token).map_err(|_| ErrorKind::PermissionDenied)?;
        let federation = self
            .preferences
            .read(|state| Ok(state.federation.clone()))
            .await?;
        let providers: Vec<_> = federation
            .providers
            .iter()
            .filter(|provider| provider.accepts(&claims))
            .collect();
        if providers.is_empty() {
            return Ok(None);
        }
        // 교시: "모든 기능, 분기, 예외 처리는 항상 '작동이 되어야 하는
        // 상황'을 원칙으로 하며"
        // A provider round trip that failed answers its own kind and cause, so
        // the console keeps its sign-in and the log names the provider fault.
        let mut unreached = None;
        for provider in providers {
            let user = match self.account(provider, token).await {
                Ok(user) => user,
                Err(cause) => {
                    // 교시: "직접 화면과 로그를 보면서 제어하는 방식만
                    // 허용한다."
                    wasm_direct_core::tracing::warn!(
                        "account {}: {cause}",
                        provider.provider_id
                    );
                    if *cause.kind() != ErrorKind::PermissionDenied {
                        unreached = Some(cause);
                    }
                    continue;
                }
            };
            if federation.links.iter().any(|link| {
                link.provider_id == provider.provider_id
                    && link.user.sub == user.sub
            }) {
                if self.sessions.len() >= consts::SESSION_COUNT {
                    self.sessions.retain(|_, (expires, _)| {
                        *expires >= consts::RELAY_SESSION_EXPIRY
                    });
                }
                let expires = oidc::claims(token)?["exp"]
                    .as_i64()
                    .ok_or(ErrorKind::PermissionDenied)?;
                self.sessions.insert(
                    token.into(),
                    (expires.min(now + consts::SESSION_SECONDS), user.clone()),
                );
                return Ok(Some(user));
            }
        }
        Err(unreached.unwrap_or_else(|| ErrorKind::PermissionDenied.into()))
    }

    async fn request(
        &mut self,
        local: bool,
        user: User,
        path: &str,
        method: &str,
        body: &[u8],
    ) -> Result<Value> {
        if path == consts::PATH && method == "GET" {
            let owner = self.controller.clone();
            return self.preferences.read(move |state| {
                let federation = &state.federation;
                let providers: Vec<_> = federation.providers.iter()
                    .filter(|provider| local && provider.owner_controller == owner).collect();
                let links: Vec<_> = federation.links.iter()
                    .filter(|link| local || link.user.sub == user.sub)
                    .filter_map(|link| federation.providers.iter()
                        .find(|provider| provider.provider_id == link.provider_id)
                        .map(|provider| json!({"provider":provider,"user":link.user}))).collect();
                Ok(json!({"providers":providers,"links":links}))
            }).await;
        }
        // 교시: "오직 로컬 컨트롤러 제어만 가능하다." Provider mutations
        // arrive through the exact loopback listener and console origin.
        if !local {
            return Err(ErrorKind::PermissionDenied.into());
        }
        // 교시: "token 이 일치하면 동일한 사용자 접근으로 간주한다."
        // "이 정보는 로컬 컨트롤러에 있다."
        // The outbound relay owner registers its opaque credential through
        // this local account queue before admitting remote requests.
        #[cfg(feature = "relay")]
        if path == consts::RELAY {
            let relay: Relay = serde_json::from_slice(body)?;
            if relay.token.is_empty() || relay.token.len() > consts::TOKEN_BYTES
            {
                return Err(ErrorKind::InvalidInput.into());
            }
            let lease = serde_json::to_string(&(&relay.token, &relay.lease))?;
            if method == consts::DELETE {
                if self.sessions.get(&lease).is_some_and(|(expires, user)| {
                    *expires == consts::RELAY_OWNER_EXPIRY
                        && user.sub == relay.subject
                }) {
                    self.sessions.remove(&lease);
                }
                let mut retained = false;
                for (key, (expires, _)) in &self.sessions {
                    if *expires == consts::RELAY_OWNER_EXPIRY {
                        let (token, _): (String, String) =
                            serde_json::from_str(key)?;
                        retained |= token == relay.token;
                    }
                }
                if !retained {
                    self.sessions.remove(&relay.token);
                }
                return Ok(json!({"registered":false}));
            }
            if method != consts::POST {
                return Err(ErrorKind::InvalidInput.into());
            }
            let subject = relay.subject;
            let user = self
                .preferences
                .read(move |state| {
                    state
                        .federation
                        .links
                        .iter()
                        .find(|link| link.user.sub == subject)
                        .map(|link| link.user.clone())
                        .ok_or_else(|| ErrorKind::NotFound.into())
                })
                .await?;
            self.sessions
                .insert(lease, (consts::RELAY_OWNER_EXPIRY, user.clone()));
            self.sessions
                .insert(relay.token, (consts::RELAY_SESSION_EXPIRY, user));
            return Ok(json!({"registered":true}));
        }
        if path == consts::REFRESH && method == "POST" {
            let input: Value = serde_json::from_slice(body)?;
            let id = input["providerId"]
                .as_str()
                .ok_or(ErrorKind::InvalidInput)?
                .to_string();
            let subject = input["subject"]
                .as_str()
                .ok_or(ErrorKind::InvalidInput)?
                .to_string();
            let link_id = id.clone();
            let link_subject = subject.clone();
            let provider = self
                .preferences
                .read(move |state| {
                    let accounts = &state.federation;
                    if !accounts.links.iter().any(|link| {
                        link.provider_id == link_id
                            && link.user.sub == link_subject
                    }) {
                        return Err(ErrorKind::PermissionDenied.into());
                    }
                    accounts
                        .providers
                        .iter()
                        .find(|provider| provider.provider_id == link_id)
                        .cloned()
                        .ok_or_else(|| ErrorKind::NotFound.into())
                })
                .await?;
            let tokens = oidc::refresh(&provider, &input).await?;
            // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수
            // 없다." The console renewal keeps the controller's stored refresh
            // token current, so its minted peer tokens stay valid.
            if let Some(rotated) = tokens["refresh_token"].as_str() {
                let rotated = rotated.to_string();
                self.preferences
                    .change(move |state| {
                        // 교시: "JSON 설정 파일은 4KiB 를 초과할 수 없다."
                        // 교시: "두 관계는 다대다 관계이자 독립이다."
                        // One account keeps one refresh token: the renewed
                        // link holds it and the account's other links drop
                        // theirs.
                        for link in state
                            .federation
                            .links
                            .iter_mut()
                            .filter(|link| link.user.sub == subject)
                        {
                            link.refresh = (link.provider_id == id)
                                .then(|| rotated.clone());
                        }
                        Ok(())
                    })
                    .await?;
            }
            return Ok(tokens);
        }
        if path == consts::PROVIDERS && method == "POST" {
            let input: Registration = serde_json::from_slice(body)?;
            let provider = Provider::new(self.controller.clone(), input)?;
            let metadata = provider.discover().await?;
            let saved = provider.clone();
            self.preferences
                .change(move |state| {
                    if !state.federation.providers.contains(&saved) {
                        state.federation.providers.push(saved);
                    }
                    Ok(())
                })
                .await?;
            return Ok(json!({"provider":provider,"metadata":metadata}));
        }
        if matches!(method, consts::POST | PREPARE_SHARE)
            && let Some(id) = share_id(path)
        {
            let input: Share = serde_json::from_slice(body)?;
            let id = id.to_string();
            let controller = self.controller.clone();
            let provider = self
                .preferences
                .read(move |state| {
                    state
                        .federation
                        .providers
                        .iter()
                        .find(|provider| {
                            provider.provider_id == id
                                && provider.owner_controller == controller
                        })
                        .cloned()
                        .ok_or_else(|| ErrorKind::NotFound.into())
                })
                .await?;
            let publication = Publication {
                origin: self.origin.clone(),
                provider,
                share: input,
            };
            // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
            // Preparation releases this state owner before publication I/O.
            return if method == PREPARE_SHARE {
                Ok(serde_json::to_value(publication)?)
            } else {
                publication.execute().await
            };
        }
        if path == consts::LINKS && method == "POST" {
            let input: Value = serde_json::from_slice(body)?;
            let invite =
                input["invite"].as_str().ok_or(ErrorKind::InvalidInput)?;
            let token = input["accessToken"]
                .as_str()
                .ok_or(ErrorKind::InvalidInput)?;
            let provider =
                oidc::invitation(&self.origin, invite).await?.payload;
            let user = self.account(&provider, token).await?;
            // 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에
            // 등록된다. 이 정보는 로컬 컨트롤러에 있다."
            // The console sign-in hands its refresh token to the link so this
            // controller mints its own peer access tokens.
            let refresh = input["refreshToken"]
                .as_str()
                .filter(|value| {
                    !value.is_empty() && value.len() <= consts::TOKEN_BYTES
                })
                .map(ToString::to_string);
            let link = Link {
                provider_id: provider.provider_id.clone(),
                user: user.clone(),
                refresh,
            };
            let saved = provider.clone();
            self.preferences
                .change(move |state| {
                    if !state.federation.providers.contains(&saved) {
                        state.federation.providers.push(saved);
                    }
                    state.federation.links.retain(|previous| {
                        previous.provider_id != link.provider_id
                            || previous.user.sub != link.user.sub
                    });
                    // 교시: "JSON 설정 파일은 4KiB 를 초과할 수 없다."
                    // A handed refresh token replaces the account's earlier
                    // one.
                    if link.refresh.is_some() {
                        for previous in
                            state.federation.links.iter_mut().filter(
                                |previous| previous.user.sub == link.user.sub,
                            )
                        {
                            previous.refresh = None;
                        }
                    }
                    state.federation.links.push(link);
                    Ok(())
                })
                .await?;
            return Ok(json!({"provider":provider,"user":user}));
        }
        Err(ErrorKind::NotFound.into())
    }
}

async fn answer<T: Send + Unpin>(reply: TypedTx<T>, value: T) {
    let _ = reply.send(value).await;
    let _ = reply.close().await;
}

async fn run(
    mut owner: Owner,
    commands: TypedPipe2<Command>,
    _processes: crate::process::Processes,
) -> Result<()> {
    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데, 작업이
    // 없으면 스케줄러가 CPU를 할당하지 않고"
    // The owner loop awaits its SQ alone: each operation with its provider
    // I/O and each reply runs in its own eDMA task over a cache snapshot.
    let mut completions = Vec::<LocalJoinHandle<()>>::new();
    let result = async {
        loop {
            crate::task::reap(&mut completions).await;
            match commands.rx.next().await? {
                Command::Authenticate(token, reply) => {
                    let mut snapshot = owner.clone();
                    let cached = commands.tx.detach();
                    // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고,
                    // 여러 작업이 동시에 닥쳐 바쁠 땐 스케줄러가 자동으로
                    // busy-poll 을 하므로"
                    // A generation operation runs in its own task as well, so
                    // a provider round trip holds only its own caller.
                    let _processes = _processes.clone();
                    completions.push(spawn_local(async move {
                        let fresh = !snapshot.sessions.contains_key(&token);
                        let result =
                            cfg_select! {
                                all(windows, feature = "lifecycle") => {
                                    implementation::invoke(
                                        &mut snapshot,
                                        &_processes,
                                        implementation::Operation::Authenticate(
                                            token.clone(),
                                        ),
                                    )
                                    .await
                                    .and_then(|value| {
                                        serde_json::from_value(value)
                                            .map_err(Into::into)
                                    })
                                }
                                _ => snapshot.authenticate(&token).await,
                            };
                        let session = snapshot
                            .sessions
                            .remove(&token)
                            .filter(|_| fresh)
                            .map(|session| (token, session));
                        let _ = cached
                            .send(Command::Cached {
                                keys: snapshot.keys,
                                session,
                            })
                            .await;
                        answer(reply, result).await;
                    }));
                }
                Command::Request {
                    local,
                    user,
                    path,
                    method,
                    body,
                    reply,
                } => {
                    // 교시: "token 이 일치하면 동일한 사용자 접근으로
                    // 간주한다."
                    // Relay credentials change this owner's session
                    // table, so their registration stays in the loop.
                    let retained = cfg_select! {
                        feature = "relay" => path == consts::RELAY,
                        _ => false,
                    };
                    if retained {
                        let result = cfg_select! {
                            all(windows, feature = "lifecycle") => {
                                implementation::invoke(
                                    &mut owner,
                                    &_processes,
                                    implementation::Operation::Request {
                                        local,
                                        user,
                                        path,
                                        method,
                                        body,
                                    },
                                )
                                .await
                            }
                            _ => {
                                owner
                                    .request(local, user, &path, &method, &body)
                                    .await
                            }
                        };
                        completions.push(spawn_local(answer(reply, result)));
                    } else {
                        let mut snapshot = owner.clone();
                        let _processes = _processes.clone();
                        completions.push(spawn_local(async move {
                            let result = cfg_select! {
                                all(windows, feature = "lifecycle") => {
                                    implementation::invoke(
                                        &mut snapshot,
                                        &_processes,
                                        implementation::Operation::Request {
                                            local,
                                            user,
                                            path,
                                            method,
                                            body,
                                        },
                                    )
                                    .await
                                }
                                _ => {
                                    snapshot
                                        .request(
                                            local, user, &path, &method, &body,
                                        )
                                        .await
                                }
                            };
                            answer(reply, result).await;
                        }));
                    }
                }
                Command::Cached { keys, session } => {
                    owner.keys.extend(keys);
                    if let Some((token, session)) = session {
                        if owner.sessions.len() >= consts::SESSION_COUNT {
                            owner.sessions.retain(|_, (expires, _)| {
                                *expires >= consts::RELAY_SESSION_EXPIRY
                            });
                        }
                        owner.sessions.insert(token, session);
                    }
                }
                Command::Close(reply) => {
                    for work in completions.drain(..) {
                        work.busy_join().await;
                    }
                    answer(reply, true).await;
                    return Ok(());
                }
            }
        }
    }
    .await;
    for work in completions {
        work.busy_join().await;
    }
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    result.and(read).and(write)
}
