//! Local account bindings own their outbound console relay sessions.

#[cfg(all(windows, feature = "lifecycle"))]
pub(crate) mod implementation;

use alloc::{collections::BTreeMap, format, string::String};
use core::time::Duration;
use wasm_direct_console::User;
use wasm_direct_console_relay::{
    Registered, Registration, consts, session::Session,
};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::RawFd,
    future::{LocalJoinHandle, spawn_local},
    futures::{
        self, FutureExt,
        future::{Either, select},
    },
    pipe::{TypedRx, TypedTx},
    result::Result,
};
use wasm_direct_tls::websocket::Client;

use super::Identity;
use crate::{Settings, ledger::Owner, platform::DiagnosticLevel};

enum Command {
    Bind(User, String),
    Token(String, TypedTx<String>),
    Close(TypedTx<bool>),
}

#[derive(Copy, Clone)]
pub(crate) struct Tunnels(TypedTx<Command, RawFd>);

impl Tunnels {
    pub async fn open(
        settings: Settings,
        identity: Identity,
        ledger: Owner,
    ) -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        let queue = builtins::pipe::pipe2(consts::COMMANDS).await?;
        let owner = Self(queue.tx.detach());
        let work = spawn_local(async move {
            let mut sessions = BTreeMap::<
                String,
                (String, TypedTx<bool>, LocalJoinHandle<()>),
            >::new();
            loop {
                match queue.rx.next().await? {
                    Command::Bind(user, token) => {
                        // Renewed credentials belong to the next connection.
                        if let Some((current, _, _)) =
                            sessions.get_mut(&user.sub)
                        {
                            *current = token;
                            continue;
                        }
                        let stop =
                            builtins::pipe::pipe2(consts::REPLIES).await?;
                        let subject = user.sub.clone();
                        let work = spawn_local(resident(
                            settings.clone(),
                            identity.clone(),
                            ledger.clone(),
                            user,
                            owner,
                            stop.rx,
                        ));
                        sessions.insert(subject, (token, stop.tx, work));
                    }
                    Command::Token(subject, reply) => {
                        let token = sessions
                            .get(&subject)
                            .map(|(token, _, _)| token.clone())
                            .unwrap_or_default();
                        let _ = reply.send(token).await;
                        let _ = reply.close().await;
                    }
                    Command::Close(reply) => {
                        for (_, (_, stop, work)) in sessions {
                            let _ = stop.send(true).await;
                            work.await;
                            let _ = stop.close().await;
                        }
                        let _ = reply.send(true).await;
                        let _ = reply.close().await;
                        break;
                    }
                }
            }
            queue.rx.close().await?;
            queue.tx.close().await
        });
        Ok((owner, work))
    }

    pub async fn bind(&self, user: User, token: String) -> Result<()> {
        self.0.send(Command::Bind(user, token)).await
    }

    async fn token(self, subject: &str) -> Result<String> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        self.0
            .send(Command::Token(subject.into(), reply.tx))
            .await?;
        let token = reply.rx.next().await;
        reply.rx.close().await?;
        token
    }

    pub async fn close(self) -> Result<()> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        self.0.send(Command::Close(reply.tx)).await?;
        reply.rx.next().await?;
        reply.rx.close().await
    }
}

async fn registration(
    settings: &Settings,
    identity: &Identity,
    ledger: &Owner,
    user: &User,
    token: &str,
) -> Result<Registration> {
    let subject = user.sub.clone();
    let ticket = ledger
        .read(move |ledger| {
            Ok(ledger
                .relay_bindings
                .get(&subject)
                .cloned()
                .unwrap_or_default())
        })
        .await?;
    let info = identity.info().await;
    #[cfg(feature = "accounts")]
    let provider = if settings.subsystems.accounts() {
        let subject = user.sub.clone();
        let claims = if token.is_empty() {
            None
        } else {
            Some(wasm_direct_console::oidc::claims(token)?)
        };
        settings
            .preferences
            .as_ref()
            .ok_or(ErrorKind::NotConnected)?
            .read(move |state| {
                Ok(state
                    .federation
                    .providers
                    .iter()
                    .find(|provider| {
                        state.federation.links.iter().any(|link| {
                            link.provider_id == provider.provider_id
                                && link.user.sub == subject
                        }) && claims
                            .as_ref()
                            .is_none_or(|claims| provider.accepts(claims))
                    })
                    .cloned())
            })
            .await?
    } else {
        None
    };
    Ok(Registration {
        info,
        subject: user.sub.clone(),
        // 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에
        // 등록된다. 이 정보는 로컬 컨트롤러에 있다."
        token: token.into(),
        ticket,
        #[cfg(feature = "accounts")]
        provider,
    })
}

#[cfg(not(all(windows, feature = "lifecycle")))]
async fn connect(
    settings: &Settings,
    identity: &Identity,
    ledger: &Owner,
    user: &User,
    token: &str,
) -> Result<Client> {
    let registration =
        registration(settings, identity, ledger, user, token).await?;
    let url = format!(
        "{}{}",
        settings.config.console_origin.replacen("http", "ws", 1),
        consts::SESSION_PATH
    );
    let mut client = wasm_direct_console_relay::session::deadline(
        Client::connect(&url),
        consts::REGISTER_SECONDS,
    )
    .await?;
    let answer = async {
        let (mut receiver, sender) = client.split();
        sender
            .send(true, &serde_json::to_vec(&registration)?)
            .await?;
        let received = wasm_direct_console_relay::session::deadline(
            receiver.recv_limit(consts::REGISTER_BYTES),
            consts::REGISTER_SECONDS,
        )
        .await?
        .ok_or(ErrorKind::UnexpectedEof)?;
        if !received.text {
            return Err(ErrorKind::InvalidData.into());
        }
        let registered: Registered = serde_json::from_slice(&received.bytes)?;
        let subject = user.sub.clone();
        ledger
            .change(move |ledger| {
                if ledger.relay_bindings.get(&subject)
                    == Some(&registered.ticket)
                {
                    return Ok(((), false));
                }
                ledger.relay_bindings.insert(subject, registered.ticket);
                Ok(((), true))
            })
            .await
    }
    .await;
    match answer {
        Ok(()) => Ok(client),
        Err(error) => {
            let _ = client.close().await;
            Err(error)
        }
    }
}

// 교시: "로그 파일은 실행 시 1개가 자동 생성되며, 생애주기와 함께해야
// 하며, plain 으로 저장해야 하고, 용량이 MiB 로 가는 일이 없어야 하며,
// 오류 등 중요 진단 정보만 포함해야 한다."
async fn trace(settings: &Settings, kind: &ErrorKind) {
    if let Some(diagnostics) = &settings.diagnostics {
        let _ = diagnostics
            .write(
                DiagnosticLevel::Error,
                format_args!("console relay: {kind:?}"),
            )
            .await;
    }
}

async fn resident(
    settings: Settings,
    identity: Identity,
    ledger: Owner,
    user: User,
    owner: Tunnels,
    stopped: TypedRx<bool>,
) {
    #[cfg(all(windows, feature = "lifecycle"))]
    {
        implementation::resident(
            settings, identity, ledger, user, owner, stopped,
        )
        .await;
    }
    #[cfg(not(all(windows, feature = "lifecycle")))]
    {
        let stop = stopped.next().fuse();
        futures::pin_mut!(stop);
        loop {
            let opening = async {
                let token = owner.token(&user.sub).await?;
                connect(&settings, &identity, &ledger, &user, &token).await
            };
            futures::pin_mut!(opening);
            let result = match select(opening, &mut stop).await {
                Either::Right(_) => break,
                Either::Left((result, _)) => result,
            };
            match result {
                Ok(mut client) => {
                    // 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의
                    // 모든 제어가 즉각 가능하게 한다."
                    let done = match Session::open().await {
                        Ok(session) => {
                            let link = session.link();
                            let running = session.run(
                                &mut client,
                                Some(
                                    wasm_direct_console_relay::session::Target {
                                        address: settings.listen,
                                        origin: settings
                                            .config
                                            .console_origin
                                            .clone(),
                                    },
                                ),
                                async {},
                            );
                            futures::pin_mut!(running);
                            match select(&mut running, &mut stop).await {
                                Either::Left((result, _)) => {
                                    if let Err(error) = result {
                                        trace(&settings, error.kind()).await;
                                    }
                                    false
                                }
                                Either::Right((_, running)) => {
                                    let _ = futures::future::join(
                                        link.stop(),
                                        running,
                                    )
                                    .await;
                                    true
                                }
                            }
                        }
                        Err(error) => {
                            trace(&settings, error.kind()).await;
                            false
                        }
                    };
                    let _ = client.close().await;
                    if done {
                        break;
                    }
                }
                Err(error) => {
                    trace(&settings, error.kind()).await;
                }
            }
            let retry = builtins::time::sleep(Duration::from_secs(
                consts::RETRY_SECONDS,
            ));
            futures::pin_mut!(retry);
            if matches!(select(retry, &mut stop).await, Either::Right(_)) {
                break;
            }
        }
    }
    #[cfg(not(all(windows, feature = "lifecycle")))]
    let _ = stopped.close().await;
}
