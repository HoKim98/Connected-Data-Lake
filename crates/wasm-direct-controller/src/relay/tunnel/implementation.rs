//! Relay connections retain their implementation until their I/O completes.

use super::{
    Identity, Owner, Registered, Registration, Settings, Tunnels, consts,
    registration,
    session::{Session, Target},
};
use crate::engine::{Answer, Host};
use alloc::{boxed::Box, format, string::String, vec::Vec};
use core::{future::Future, pin::Pin, time::Duration};
use serde::{Deserialize, Serialize};
use wasm_direct_console::User;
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
    #[serde(default)]
    stopping: bool,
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
    serial: u64,
    token: String,
}

impl Host for Local<'_> {
    fn call(&mut self, request: Vec<u8>) -> Answer<'_> {
        Box::pin(async move {
            match serde_json::from_slice(&request)? {
                Call::Context => {
                    let registration = registration(
                        self.settings,
                        self.identity,
                        self.ledger,
                        self.user,
                        &self.token,
                    )
                    .await?;
                    // The predecessor retains its admitted bearer while the
                    // account owner registers the successor's credential.
                    if self.token.is_empty() {
                        self.token = registration.credential().into();
                    }
                    Ok(serde_json::to_vec(&Context {
                        origin: self.settings.config.console_origin.clone(),
                        address: self.settings.listen.to_string(),
                        registration,
                        stopping: self.settings.shutdown.stopped().await?,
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
                    self.tunnels
                        .registered(&self.user.sub, self.serial)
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
    serial: u64,
    token: String,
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
            serial,
            token,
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
    let (client, registered) = super::open(&context.registration).await?;
    let answer = async {
        call(host, Call::Registered(registered)).await?;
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

// 교시: "token 이 일치하면 동일한 사용자 접근으로 간주한다."
// "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
// The relay invocation owns one local account credential through the final
// stream completion. The account queue retains it across DLL generations.
#[cfg(feature = "accounts")]
struct Account {
    token: String,
    lease: String,
}

#[cfg(feature = "accounts")]
impl Account {
    async fn open(context: &Context) -> Result<Option<Self>> {
        if context.registration.provider.is_none() {
            return Ok(None);
        }
        let mut bytes = [0_u8; consts::ACCOUNT_LEASE_BYTES];
        builtins::clock::fill_random(&mut bytes).await?;
        let account = Self {
            token: context.registration.credential().into(),
            lease: wasm_direct_fs::hex(&bytes),
        };
        account.request(context, consts::ACCOUNT_POST).await?;
        Ok(Some(account))
    }

    async fn request(&self, context: &Context, method: &str) -> Result<()> {
        let url = format!(
            "{}{}{}",
            consts::HTTP_PREFIX,
            context.address,
            crate::accounts::RELAY,
        );
        let body = serde_json::to_vec(&serde_json::json!({
            "subject":context.registration.subject,"token":self.token,
            "lease":self.lease,
        }))?;
        let response = wasm_direct_tls::request(wasm_direct_tls::Request {
            method,
            url: &url,
            headers: &[
                (consts::ORIGIN_HEADER, &context.origin),
                (consts::CONTENT_TYPE_HEADER, consts::JSON_CONTENT_TYPE),
            ],
            body: &body,
        })
        .await?;
        if response.status != consts::ACCOUNT_OK {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(())
    }
}

async fn serve(
    mut client: Client,
    context: &Context,
    session: Session,
) -> Result<()> {
    let answer = session
        .run(
            &mut client,
            Target {
                address: context
                    .address
                    .parse()
                    .map_err(|_| ErrorKind::InvalidInput)?,
                origin: context.origin.clone(),
            },
            async {},
        )
        .await;
    let _ = client.close().await;
    answer
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
// 끊기지 않게 하는 것을 포함한다."
// Each admitted call owns one immutable credential. The account owner starts
// its successor and sends retirement only after that successor registers.
#[unsafe(no_mangle)]
pub fn wasm_direct_controller_relay<'a>(
    host: &'a mut dyn Host,
    mut stop: Stop<'a>,
) -> Answer<'a> {
    Box::pin(async move {
        call(
            host,
            Call::Diagnostic("starting generic relay connection".into()),
        )
        .await?;
        let context: Context =
            serde_json::from_slice(&call(host, Call::Context).await?)?;
        #[cfg(feature = "accounts")]
        let account = Account::open(&context).await?;
        let result = async {
            let mut reported = String::new();
            loop {
                let connected = {
                    let opening = connect(host, &context);
                    futures::pin_mut!(opening);
                    match select(opening, stop.as_mut()).await {
                        Either::Right((_, opening)) => {
                            // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를
                            // 통해서만 가능하고, 예외는 없다."
                            // Join the admitted open before releasing callback
                            // code, buffers and the implementation reference.
                            if let Ok(client) = opening.await {
                                let _ = client.close().await;
                            }
                            return Ok(serde_json::to_vec(&Outcome::Stopped)?);
                        }
                        Either::Left((connected, _)) => connected,
                    }
                };
                let outcome = match connected {
                    Ok(client) => {
                        reported.clear();
                        let session = Session::open().await?;
                        let link = session.link();
                        let serving = serve(client, &context, session);
                        futures::pin_mut!(serving);
                        match select(serving, stop.as_mut()).await {
                            Either::Right((shutdown, serving)) => {
                                if shutdown.unwrap_or(true) {
                                    let _ = link.stop().await;
                                } else {
                                    let _ = link.retire().await;
                                }
                                // The session joins its pending receive and
                                // every reverse
                                // stream before the resident reclaims us.
                                let _ = serving.await;
                                return Ok(serde_json::to_vec(
                                    &Outcome::Stopped,
                                )?);
                            }
                            Either::Left((answer, _)) => answer,
                        }
                    }
                    Err(error) => Err(error),
                };
                if let Err(error) = outcome {
                    let message = format!("generic relay connection: {error}");
                    if message != reported {
                        call(host, Call::Diagnostic(message.clone())).await?;
                        reported = message;
                    }
                }
                // 교시: "이 정보는 로컬 컨트롤러에 있다."
                // A reconnect retains the admitted context, including an opaque
                // stored credential. Credential changes arrive as a new call.
                let retry = builtins::time::sleep(Duration::from_millis(
                    consts::RETRY_MILLISECONDS,
                ));
                futures::pin_mut!(retry);
                if matches!(
                    select(retry, stop.as_mut()).await,
                    Either::Right(_)
                ) {
                    return Ok(serde_json::to_vec(&Outcome::Stopped)?);
                }
            }
        }
        .await;
        #[cfg(feature = "accounts")]
        if let Some(account) = account {
            account.request(&context, consts::ACCOUNT_DELETE).await?;
        }
        result
    })
}
