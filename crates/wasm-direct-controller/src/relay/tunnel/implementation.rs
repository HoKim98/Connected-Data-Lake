//! Relay connections retain their implementation until their I/O completes.

use super::{Identity, Owner, Settings, Tunnels, registration};
use crate::engine::{Answer, Host};
use alloc::{boxed::Box, format, string::String, vec::Vec};
use core::{future::Future, pin::Pin, time::Duration};
use serde::{Deserialize, Serialize};
use wasm_direct_console::User;
use wasm_direct_console_relay::{
    Registered, Registration, consts,
    session::{Session, Target, deadline},
};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    futures::{
        self, FutureExt,
        future::{Either, select},
    },
    pipe::TypedRx,
    result::Result,
};
use wasm_direct_tls::websocket::Client;

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
// 끊기지 않게 하는 것을 포함한다."
// The resident owns this pending receive and its vtable across connections.
// The implementation borrows it; a reconnect leaves that receive in place.
pub(crate) type Stop<'a> = Pin<&'a mut dyn Future<Output = Result<bool>>>;

#[derive(Deserialize, Serialize)]
enum Call {
    Context,
    Registered(Registered),
    Diagnostic(String),
}

#[derive(Deserialize, Serialize)]
struct Context {
    origin: String,
    address: String,
    registration: Registration,
}

#[derive(Deserialize, Serialize)]
enum Outcome {
    Stopped,
    Reconnect,
    Retry,
}

struct Local<'a> {
    settings: &'a Settings,
    identity: &'a Identity,
    ledger: &'a Owner,
    user: &'a User,
    tunnels: Tunnels,
}

impl Host for Local<'_> {
    fn call(&mut self, request: Vec<u8>) -> Answer<'_> {
        Box::pin(async move {
            match serde_json::from_slice(&request)? {
                Call::Context => {
                    let token = self.tunnels.token(&self.user.sub).await?;
                    let registration = registration(
                        self.settings,
                        self.identity,
                        self.ledger,
                        self.user,
                        &token,
                    )
                    .await?;
                    Ok(serde_json::to_vec(&Context {
                        origin: self.settings.config.console_origin.clone(),
                        address: self.settings.listen.to_string(),
                        registration,
                    })?)
                }
                Call::Registered(registered) => {
                    let subject = self.user.sub.clone();
                    self.ledger
                        .change(move |ledger| {
                            if ledger.relay_bindings.get(&subject)
                                == Some(&registered.ticket)
                            {
                                return Ok(((), false));
                            }
                            ledger
                                .relay_bindings
                                .insert(subject, registered.ticket);
                            Ok(((), true))
                        })
                        .await?;
                    Ok(Vec::new())
                }
                Call::Diagnostic(message) => {
                    if let Some(diagnostics) = &self.settings.diagnostics {
                        diagnostics
                            .write(
                                crate::platform::DiagnosticLevel::Error,
                                format_args!("console relay: {message}"),
                            )
                            .await?;
                    }
                    Ok(Vec::new())
                }
            }
        })
    }
}

pub(super) async fn resident(
    settings: Settings,
    identity: Identity,
    ledger: Owner,
    user: User,
    tunnels: Tunnels,
    stopped: TypedRx<bool>,
) {
    {
        let stop = stopped.next().fuse();
        futures::pin_mut!(stop);
        let mut host = Local {
            settings: &settings,
            identity: &identity,
            ledger: &ledger,
            user: &user,
            tunnels,
        };
        loop {
            // 교시: "자동 업데이트 기능으로 컨트롤러를 무중단 배포하라."
            // The call pins its DLL through all relay socket and worker drops.
            let answer = match settings.processes.generation().await {
                Ok(Some(generation)) => {
                    generation.relay(&mut host, stop.as_mut()).await
                }
                Ok(None) => {
                    wasm_direct_controller_relay(&mut host, stop.as_mut()).await
                }
                Err(error) => Err(error),
            };
            let outcome =
                answer.and_then(|value| Ok(serde_json::from_slice(&value)?));
            match outcome {
                Ok(Outcome::Stopped) => break,
                Ok(Outcome::Reconnect) => continue,
                Ok(Outcome::Retry) => (),
                Err(error) => super::trace(&settings, error.kind()).await,
            }
            let retry = builtins::time::sleep(Duration::from_millis(
                consts::RETRY_MILLISECONDS,
            ));
            futures::pin_mut!(retry);
            if matches!(select(retry, stop.as_mut()).await, Either::Right(_)) {
                break;
            }
        }
    }
    let _ = stopped.close().await;
}

async fn call(host: &mut dyn Host, call: Call) -> Result<Vec<u8>> {
    host.call(serde_json::to_vec(&call)?).await
}

async fn connect(host: &mut dyn Host, context: &Context) -> Result<Client> {
    let url = format!(
        "{}{}",
        context.origin.replacen("http", "ws", 1),
        consts::SESSION_PATH
    );
    let mut client =
        deadline(Client::connect(&url), consts::REGISTER_SECONDS).await?;
    let answer = async {
        let (mut receiver, sender) = client.split();
        sender
            .send(true, &serde_json::to_vec(&context.registration)?)
            .await?;
        let received = deadline(
            receiver.recv_limit(consts::REGISTER_BYTES),
            consts::REGISTER_SECONDS,
        )
        .await?
        .ok_or(ErrorKind::UnexpectedEof)?;
        if !received.text {
            return Err(ErrorKind::InvalidData.into());
        }
        call(
            host,
            Call::Registered(serde_json::from_slice(&received.bytes)?),
        )
        .await?;
        Ok(())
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

// 교시: "그리고 릴레이 연결도 계속 끊기고, 새로고침하면 릴레이 연결도
// 안 되기도 한다. 릴레이 연결도 동일하게 0.1초 내 즉각적이어야 한다."
// Only owned bytes and resident vtables cross the implementation boundary.
#[unsafe(no_mangle)]
pub fn wasm_direct_controller_relay<'a>(
    host: &'a mut dyn Host,
    mut stop: Stop<'a>,
) -> Answer<'a> {
    Box::pin(async move {
        let connected = {
            let opening = async {
                let context: Context =
                    serde_json::from_slice(&call(host, Call::Context).await?)?;
                let client = connect(host, &context).await?;
                Ok::<_, wasm_direct_core::error::Error>((client, context))
            };
            futures::pin_mut!(opening);
            match select(opening, stop.as_mut()).await {
                Either::Right(_) => {
                    return Ok(serde_json::to_vec(&Outcome::Stopped)?);
                }
                Either::Left((connected, _)) => connected,
            }
        };
        let (mut client, context) = match connected {
            Ok(connected) => connected,
            Err(error) => {
                call(host, Call::Diagnostic(format!("{:?}", error.kind())))
                    .await?;
                return Ok(serde_json::to_vec(&Outcome::Retry)?);
            }
        };
        let (answer, outcome) = {
            let session = Session::open().await?;
            let link = session.link();
            let running = session.run(
                &mut client,
                Some(Target {
                    address: context
                        .address
                        .parse()
                        .map_err(|_| ErrorKind::InvalidInput)?,
                    origin: context.origin,
                }),
                async {},
            );
            futures::pin_mut!(running);
            match select(&mut running, stop.as_mut()).await {
                Either::Left((answer, _)) => (answer, Outcome::Reconnect),
                Either::Right((_, running)) => {
                    let (_, answer) =
                        futures::future::join(link.stop(), running).await;
                    (answer, Outcome::Stopped)
                }
            }
        };
        if let Err(error) = answer {
            call(host, Call::Diagnostic(format!("{:?}", error.kind()))).await?;
        }
        let _ = client.close().await;
        Ok(serde_json::to_vec(&outcome)?)
    })
}
