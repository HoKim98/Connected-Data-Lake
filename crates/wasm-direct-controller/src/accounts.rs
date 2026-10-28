//! One eDMA owner serves local provider registration and federated accounts.
mod consts;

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
    future::{LocalJoinHandle, spawn_local},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

pub(crate) use consts::{PATH, PREFIX};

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
    Close(TypedTx<bool>),
}

struct Owner {
    preferences: configuration::Owner,
    controller: String,
    origin: String,
    keys: BTreeMap<String, (i64, Vec<auth::Key>)>,
    sessions: BTreeMap<String, (i64, User)>,
}

impl Accounts {
    // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
    // wasm-direct-core task spawn + pipe2 로"
    pub(crate) async fn open(
        settings: &Settings,
    ) -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        let commands = builtins::pipe::pipe2(consts::REQUESTS).await?;
        let owner = Owner {
            preferences: settings
                .preferences
                .clone()
                .ok_or(ErrorKind::NotConnected)?,
            controller: crate::platform::machine_id().await,
            origin: settings.config.anonymous_link_origin.clone(),
            keys: BTreeMap::new(),
            sessions: BTreeMap::new(),
        };
        let accounts = Self {
            commands: commands.tx.detach(),
        };
        Ok((accounts, spawn_local(run(owner, commands))))
    }

    async fn submit<T: Send + Unpin>(
        &self,
        command: impl FnOnce(TypedTx<T>) -> Command,
    ) -> Result<T> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let answer = match self.commands.send(command(reply.tx)).await {
            Ok(()) => reply.rx.next().await,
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
        self.submit(|reply| Command::Request {
            local,
            user: user.clone(),
            path: path.into(),
            method: method.into(),
            body: body.into(),
            reply,
        })
        .await?
    }

    pub(crate) async fn close(&self) -> Result<()> {
        self.submit(Command::Close).await.map(|_| ())
    }
}

impl Owner {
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
        if stale {
            self.keys.insert(
                provider.provider_id.clone(),
                (now, provider.keys().await?),
            );
        }
        let keys = &self.keys[&provider.provider_id].1;
        match provider.authenticate(token, keys, now) {
            Ok(user) => Ok(user),
            Err(error) => {
                // A signing-key rotation refreshes discovery within this owner.
                let keys = provider.keys().await?;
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
        if let Some((_, user)) = self.sessions.get(token) {
            return Ok(Some(user.clone()));
        }
        let claims = oidc::claims(token)?;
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
        for provider in providers {
            let Ok(user) = self.account(provider, token).await else {
                continue;
            };
            if federation.links.iter().any(|link| {
                link.provider_id == provider.provider_id
                    && link.user.sub == user.sub
            }) {
                if self.sessions.len() >= consts::SESSION_COUNT {
                    self.sessions.clear();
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
        Err(ErrorKind::PermissionDenied.into())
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
            let provider = self
                .preferences
                .read(move |state| {
                    let accounts = &state.federation;
                    if !accounts.links.iter().any(|link| {
                        link.provider_id == id && link.user.sub == subject
                    }) {
                        return Err(ErrorKind::PermissionDenied.into());
                    }
                    accounts
                        .providers
                        .iter()
                        .find(|provider| provider.provider_id == id)
                        .cloned()
                        .ok_or_else(|| ErrorKind::NotFound.into())
                })
                .await?;
            return oidc::refresh(&provider, &input).await;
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
        if method == "POST"
            && let Some(id) = path
                .strip_prefix(consts::PROVIDER)
                .and_then(|value| value.strip_suffix(consts::SHARE))
        {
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
            return oidc::share(&self.origin, &provider).await;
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
            let link = Link {
                provider_id: provider.provider_id.clone(),
                user: user.clone(),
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

async fn run(mut owner: Owner, commands: TypedPipe2<Command>) -> Result<()> {
    let result = async {
        loop {
            match commands.rx.next().await? {
                Command::Authenticate(token, reply) => {
                    answer(reply, owner.authenticate(&token).await).await
                }
                Command::Request {
                    local,
                    user,
                    path,
                    method,
                    body,
                    reply,
                } => {
                    answer(
                        reply,
                        owner.request(local, user, &path, &method, &body).await,
                    )
                    .await;
                }
                Command::Close(reply) => {
                    answer(reply, true).await;
                    return Ok(());
                }
            }
        }
    }
    .await;
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    result.and(read).and(write)
}
