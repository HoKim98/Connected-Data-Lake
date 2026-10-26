//! Local account bindings own their outbound console relay sessions.
// 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다. 이 정보는
// 로컬 컨트롤러에 있다."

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
use crate::{Settings, ledger::Owner};

enum Command {
    Bind(User, String),
    Token(String, TypedTx<String>),
    Close(TypedTx<bool>),
}

#[derive(Clone, Copy)]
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
                        // 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는
                        // 해당 계정에 등록된다. 이 정보는 로컬 컨트롤러에
                        // 있다." A renewed login
                        // updates the next connection without
                        // replacing its current live WebSocket.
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

async fn connect(
    settings: &Settings,
    identity: &Identity,
    ledger: &Owner,
    user: &User,
    token: &str,
) -> Result<Client> {
    trace("opening local binding").await;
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
    let url = format!(
        "{}{}",
        settings.config.console_origin.replacen("http", "ws", 1),
        consts::SESSION_PATH
    );
    trace("connecting").await;
    let mut client = Client::connect(&url).await?;
    trace("WebSocket connected").await;
    let answer = async {
        let info = identity.info().await;
        let registration = Registration {
            info,
            subject: user.sub.clone(),
            token: if ticket.is_empty() {
                token.into()
            } else {
                String::new()
            },
            ticket,
        };
        let (mut receiver, sender) = client.split();
        sender
            .send(true, &serde_json::to_vec(&registration)?)
            .await?;
        let received = receiver
            .recv_limit(consts::REGISTER_BYTES)
            .await?
            .ok_or(ErrorKind::UnexpectedEof)?;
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
        Ok(()) => {
            trace("registered").await;
            Ok(client)
        }
        Err(error) => {
            let _ = client.close().await;
            Err(error)
        }
    }
}

// 교시: "직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
async fn trace(message: impl core::fmt::Display) {
    let message = format!("console relay: {message}\n");
    let _ = builtins::pipe::write(
        message.as_bytes(),
        2,
        message.len() as u64,
        false,
    )
    .await;
}

async fn resident(
    settings: Settings,
    identity: Identity,
    ledger: Owner,
    user: User,
    owner: Tunnels,
    stopped: TypedRx<bool>,
) {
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
                    let session = match Session::open().await {
                        Ok(session) => session,
                        Err(_) => break,
                    };
                    let link = session.link();
                    let done = {
                        let running = session.run(
                            &mut client,
                            Some(wasm_direct_console_relay::session::Target {
                                address: settings.listen,
                                origin: settings.config.console_origin.clone(),
                            }),
                            async {},
                        );
                        futures::pin_mut!(running);
                        match select(&mut running, &mut stop).await {
                            Either::Left((result, _)) => {
                                if let Err(error) = result {
                                    trace(error).await;
                                }
                                false
                            }
                            Either::Right((_, running)) => {
                                let _ = link.stop().await;
                                let _ = running.await;
                                true
                            }
                        }
                    };
                    let _ = client.close().await;
                    if done {
                        break;
                    }
                }
                Err(error) => {
                    trace(error).await;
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
    let _ = stopped.close().await;
}
