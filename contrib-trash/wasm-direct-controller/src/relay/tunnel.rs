//! Local account bindings own their outbound console relay sessions.

#[cfg(feature = "accounts")]
mod account;
pub(crate) mod consts;
#[cfg(all(windows, feature = "lifecycle"))]
pub(crate) mod implementation;
mod session;

use crate::task::{LocalJoinHandle, spawn_local};
use alloc::{collections::BTreeMap, format, string::String};
use core::time::Duration;
use serde::{Deserialize, Serialize};
use session::{Session, Target};
use wasm_direct_console::User;
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::RawFd,
    futures::{
        self, FutureExt, StreamExt,
        future::{Either, select},
    },
    pipe::{TypedRx, TypedTx},
    result::Result,
};
use wasm_direct_tls::websocket::Client;

use super::Identity;
use crate::{Settings, ledger::Owner, platform::DiagnosticLevel};

// 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다.
// 이 정보는 로컬 컨트롤러에 있다."
// These records cross the resident boundary; the generic relay receives
// only the opaque bearer and machine key in its HTTP upgrade.
#[derive(Deserialize, Serialize)]
struct Registration {
    info: wasm_direct_console::control::ControllerInfo,
    subject: String,
    token: String,
    ticket: String,
    #[cfg(feature = "accounts")]
    provider: Option<wasm_direct_console::oidc::Provider>,
}

impl Registration {
    fn credential(&self) -> &str {
        // 교시: "token 관리는 Ops 의 영역으로, 릴레이 서버는 token 값을
        // 마치 Map<token, Map<key, V>> 에서의 token 취급할 뿐이다."
        // The consumer account owns the namespace across OIDC token renewal.
        // Each forwarded request retains its independently checked bearer.
        #[cfg(feature = "accounts")]
        if self.provider.is_some() {
            return &self.subject;
        }
        if self.token.is_empty() {
            &self.ticket
        } else {
            &self.token
        }
    }
}

#[derive(Deserialize, Serialize)]
struct Registered {
    ticket: String,
}

enum Command {
    Bind(User, String),
    Registered(String, u64),
    #[cfg(target_os = "linux")]
    Handoff(String, u64),
    Close(TypedTx<bool>),
}

struct Connection {
    stop: TypedTx<bool, RawFd>,
    finished: TypedRx<bool>,
    work: LocalJoinHandle<()>,
}

struct Account {
    user: User,
    token: String,
    serial: u64,
    current: Connection,
    previous: alloc::vec::Vec<Connection>,
}

async fn retire(connection: Connection, shutdown: bool) -> Result<()> {
    let _ = connection.stop.send(shutdown).await;
    #[cfg(feature = "lifecycle-trace")]
    label(format!("retire sent {shutdown}")).await;
    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
    // Completion arrives on the owned CQ before polling the finished join.
    let _ = crate::task::receive(&connection.finished).await;
    #[cfg(feature = "lifecycle-trace")]
    label(format!("retire finished {shutdown}")).await;
    connection.work.busy_join().await;
    #[cfg(feature = "lifecycle-trace")]
    label(format!("retire joined {shutdown}")).await;
    let _ = connection.finished.close().await;
    Ok(())
}

// 교시: "직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
#[cfg(feature = "lifecycle-trace")]
async fn label(stage: String) {
    let message = format!("relay tunnel: {stage}\n");
    let _ = builtins::pipe::write(
        message.as_bytes(),
        consts::STDERR,
        message.len() as u64,
        false,
    )
    .await;
}

async fn next_generation(
    #[cfg(all(windows, feature = "lifecycle"))] generations: &Option<
        crate::update::Generations,
    >,
) -> Result<String> {
    #[cfg(all(windows, feature = "lifecycle"))]
    if let Some(generations) = generations {
        return generations.next().await.map(|value| value.sha256.clone());
    }
    core::future::pending().await
}

#[derive(Copy, Clone)]
pub(crate) struct Tunnels(TypedTx<Command, RawFd>);

impl Tunnels {
    pub async fn open(
        settings: Settings,
        identity: Identity,
        ledger: Owner,
    ) -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        let (queue, work) = crate::task::owner(consts::COMMANDS, move |queue| async move {
            // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
            // Generation notifications belong to their receiving account owner.
            cfg_select! {
                all(windows, feature = "lifecycle") => {
                    let generations = settings.processes.generations().await?;
                    let generation = match &generations {
                        Some(generations) => generations.next().await?.sha256.clone(),
                        None => String::new(),
                    };
                }
                _ => {
                    let generation = String::new();
                }
            }
            let owner = Self(queue.tx.detach());
            let mut sessions = BTreeMap::<String, Account>::new();
            let mut retiring = crate::task::Pending::new();
            let mut serial = 0_u64;
            let mut generation = generation;
            let mut closing = None;
            {
                let command = queue.rx.next().fuse();
                let changed = next_generation(
                    #[cfg(all(windows, feature = "lifecycle"))]
                    &generations,
                );
                futures::pin_mut!(command);
                let changed = changed.fuse();
                futures::pin_mut!(changed);
                loop {
                    if closing.is_some() && retiring.is_empty() {
                        break;
                    }
                    let received = {
                        let completed = async {
                            if retiring.is_empty() {
                                core::future::pending().await
                            } else {
                                retiring.next().await
                            }
                        }
                        .fuse();
                        futures::pin_mut!(completed);
                        futures::select_biased! {
                            value = command => Some(value?),
                            value = changed => {
                                let next = value?;
                                if next != generation && closing.is_none() {
                                    generation = next;
                                    // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
                                    // wasm-direct-core task spawn + pipe2 로"
                                    // Admission stays in this account owner. Each new call keeps its
                                    // predecessor alive until registration acknowledges readiness.
                                    for account in sessions.values_mut() {
                                        serial += 1;
                                        let connection = start(&settings, &identity, &ledger,
                                            &account.user, &account.token, owner, serial).await?;
                                        account.previous.push(core::mem::replace(&mut account.current, connection));
                                        account.serial = serial;
                                    }
                                }
                                changed.set(next_generation(
                                    #[cfg(all(windows, feature = "lifecycle"))]
                                    &generations,
                                ).fuse());
                                None
                            },
                            _ = completed => None,
                        }
                    };
                    let Some(received) = received else { continue };
                    match received {
                        Command::Bind(user, token) => {
                            if closing.is_some() {
                                // The close owner keeps serving context replies
                                // until
                                // every admitted implementation future has
                                // completed.
                            } else if let Some(account) =
                                sessions.get_mut(&user.sub)
                            {
                                if account.token != token {
                                    account.token = token;
                                    account.user = user;
                                    serial += 1;
                                    let connection = start(
                                        &settings,
                                        &identity,
                                        &ledger,
                                        &account.user,
                                        &account.token,
                                        owner,
                                        serial,
                                    )
                                    .await?;
                                    account.previous.push(core::mem::replace(
                                        &mut account.current,
                                        connection,
                                    ));
                                    account.serial = serial;
                                }
                            } else {
                                serial += 1;
                                let current = start(
                                    &settings, &identity, &ledger, &user,
                                    &token, owner, serial,
                                )
                                .await?;
                                sessions.insert(
                                    user.sub.clone(),
                                    Account {
                                        user,
                                        token,
                                        serial,
                                        current,
                                        previous: alloc::vec::Vec::new(),
                                    },
                                );
                            }
                        }
                        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게 하는 것을 포함한다."
                        #[cfg(target_os = "linux")]
                        Command::Handoff(subject, current) => {
                            if closing.is_none()
                                && let Some(account) = sessions.get_mut(&subject)
                                && account.serial == current
                            {
                                serial += 1;
                                let connection = start(
                                    &settings, &identity, &ledger,
                                    &account.user, &account.token, owner, serial,
                                ).await?;
                                account.previous.push(core::mem::replace(
                                    &mut account.current, connection,
                                ));
                                account.serial = serial;
                            }
                        }
                        Command::Registered(subject, current) => {
                            if let Some(account) = sessions.get_mut(&subject)
                                && account.serial == current
                            {
                                for previous in
                                    core::mem::take(&mut account.previous)
                                {
                                    retiring.push(crate::task::run(retire(previous, false)));
                                }
                            }
                        }
                        Command::Close(reply) => {
                            for (_, account) in core::mem::take(&mut sessions) {
                                retiring.push(crate::task::run(retire(account.current, true)));
                                for previous in account.previous {
                                    retiring.push(crate::task::run(retire(previous, true)));
                                }
                            }
                            closing = Some(reply);
                        }
                    }
                    command.set(queue.rx.next().fuse());
                }
            }
            #[cfg(all(windows, feature = "lifecycle"))]
            if let Some(generations) = generations {
                generations.close().await?;
            }
            if let Some(reply) = closing {
                let _ = reply.send(true).await;
                let _ = reply.close().await;
            }
            queue.rx.close().await?;
            queue.tx.close().await
        }).await?;
        Ok((Self(queue), work))
    }

    pub async fn bind(&self, user: User, token: String) -> Result<()> {
        self.0.send(Command::Bind(user, token)).await
    }

    async fn registered(self, subject: &str, serial: u64) -> Result<()> {
        self.0
            .send(Command::Registered(subject.into(), serial))
            .await
    }

    // 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는
    // 식으로 작업 큐를 구성해 처리해야 한다."
    #[cfg(target_os = "linux")]
    async fn handoff(self, subject: &str, serial: u64) -> Result<()> {
        self.0.send(Command::Handoff(subject.into(), serial)).await
    }

    pub async fn close(self) -> Result<()> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        self.0.send(Command::Close(reply.tx)).await?;
        crate::task::receive(&reply.rx).await?;
        reply.rx.close().await
    }
}

async fn start(
    settings: &Settings,
    identity: &Identity,
    ledger: &Owner,
    user: &User,
    token: &str,
    owner: Tunnels,
    serial: u64,
) -> Result<Connection> {
    let started = builtins::pipe::pipe2(consts::REPLIES).await?;
    let finished = builtins::pipe::pipe2(consts::REPLIES).await?;
    let settings = settings.clone();
    let identity = identity.clone();
    let ledger = ledger.clone();
    let user = user.clone();
    let token = token.into();
    let work = spawn_local(async move {
        // 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기
        // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
        let stop = builtins::pipe::pipe2(consts::REPLIES).await;
        let endpoint = stop.as_ref().map(|queue| queue.tx.detach());
        let sent = started.tx.send(endpoint.map_err(Clone::clone)).await;
        let closed = started.tx.close().await;
        if let Ok(stop) = stop {
            if sent.and(closed).is_ok() {
                resident(
                    settings, identity, ledger, user, owner, stop.rx, serial,
                    token,
                )
                .await;
            } else {
                let _ = stop.rx.close().await;
            }
            let _ = stop.tx.close().await;
        }
        let _ = finished.tx.send(true).await;
        let _ = finished.tx.close().await;
    });
    let stop = crate::task::receive(&started.rx).await;
    let closed = started.rx.close().await;
    let stop = stop??;
    closed?;
    Ok(Connection {
        stop,
        finished: finished.rx,
        work,
    })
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
        // 교시: "token 의 보안성, TTL 등은 Ops 가 알아서 잘 챙겨야 한다."
        // The retained relay credential remains opaque here;
        // the local account link supplies its provider association.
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
                        })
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
    registration: &Registration,
    ledger: &Owner,
) -> Result<Client> {
    let (client, registered) = open(registration).await?;
    let answer = async {
        let subject = registration.subject.clone();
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

// 교시: "Authorization Bearer token 헤더 값이 없으면 모든 종류의
// 요청을 거절한다." "여기서 key 값은 컨트롤러의 UUID 를 사용한다."
async fn open(registration: &Registration) -> Result<(Client, Registered)> {
    let token = registration.credential();
    if token.is_empty() || token.len() > consts::TOKEN_BYTES {
        return Err(ErrorKind::InvalidInput.into());
    }
    let url = format!(
        "{}{}{}",
        consts::ORIGIN.replacen("http", "ws", 1),
        consts::LOCAL,
        registration.info.machine
    );
    let authorization = format!("Bearer {token}");
    let client = Client::connect_with_headers(
        &url,
        None,
        &[("Authorization", &authorization)],
    )
    .await?;
    Ok((
        client,
        Registered {
            ticket: token.into(),
        },
    ))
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
    serial: u64,
    token: String,
) {
    cfg_select! {
        all(windows, feature = "lifecycle") => {
            implementation::resident(
                settings, identity, ledger, user, owner, stopped, serial, token,
            )
            .await;
        }
        not(all(windows, feature = "lifecycle")) => {
            // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
            // 끊기지 않게 하는 것을 포함한다."
            // Each admitted invocation keeps its credential while a successor
            // registers. Retirement drains the predecessor's existing streams.
            let result: Result<()> = async {
                let registration =
                    registration(&settings, &identity, &ledger, &user, &token)
                        .await?;
                #[cfg(feature = "lifecycle-trace")]
                label(format!("{serial} registration")).await;
                #[cfg(feature = "accounts")]
                let mut account = account::Credential::new(
                    &registration,
                    &Target {
                        address: settings.listen,
                        origin: settings.config.console_origin.clone(),
                    },
                )
                .await?;
                #[cfg(feature = "lifecycle-trace")]
                label(format!("{serial} credential")).await;
                let result = async {
                    let stop = stopped.next().fuse();
                    futures::pin_mut!(stop);
                    // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
                    // One record per failing kind until the relay answers.
                    let mut reported = String::new();
                    // 교시: "느긋할 땐 자원을 절약하고 바쁠 땐 DPDK 가 되는"
                    // A relay that keeps failing gets doubled delays up to the
                    // limit.
                    let mut retry = consts::RETRY_SECONDS;
                    loop {
                        let opening = async {
                            // 교시: "이 정보는 로컬 컨트롤러에 있다."
                            // Restored bindings start with the local HTTP owner.
                            // Its credential admission shares this reconnect loop.
                            #[cfg(feature = "accounts")]
                            if let Some(account) = &mut account {
                                account.register().await?;
                            }
                            connect(&registration, &ledger).await
                        };
                        futures::pin_mut!(opening);
                        let connected = match select(opening, &mut stop).await {
                            Either::Right((shutdown, opening)) => {
                                #[cfg(feature = "lifecycle-trace")]
                                label(format!("{serial} stop while opening")).await;
                                // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를
                                // 통해서만 가능하고, 예외는 없다."
                                if let Ok(client) = opening.await {
                                    let _ = client.close().await;
                                }
                                #[cfg(feature = "lifecycle-trace")]
                                label(format!("{serial} opening end")).await;
                                return Ok(shutdown.unwrap_or(true));
                            }
                            Either::Left((connected, _)) => connected,
                        };
                        match connected {
                            Ok(mut client) => {
                                reported.clear();
                                retry = consts::RETRY_SECONDS;
                                let _ = owner.registered(&user.sub, serial).await;
                                let stopped = match Session::open().await {
                                    Ok(session) => {
                                        let link = session.link();
                                        let running = session.run(
                                            &mut client,
                                            Target {
                                                address: settings.listen,
                                                origin: settings
                                                    .config
                                                    .console_origin
                                                    .clone(),
                                            },
                                            async {},
                                            #[cfg(target_os = "linux")]
                                            owner.handoff(&user.sub, serial),
                                        );
                                        futures::pin_mut!(running);
                                        match select(&mut running, &mut stop).await
                                        {
                                            Either::Left((result, _)) => {
                                                if let Err(error) = result {
                                                    trace(&settings, error.kind())
                                                        .await;
                                                }
                                                None
                                            }
                                            Either::Right((shutdown, running)) => {
                                                let shutdown =
                                                    shutdown.unwrap_or(true);
                                                #[cfg(feature = "lifecycle-trace")]
                                                label(format!("{serial} stop while running {shutdown}")).await;
                                                if shutdown {
                                                    let _ = link.stop().await;
                                                } else {
                                                    let _ = link.retire().await;
                                                }
                                                #[cfg(feature = "lifecycle-trace")]
                                                label(format!("{serial} link stopped")).await;
                                                let _ = running.await;
                                                #[cfg(feature = "lifecycle-trace")]
                                                label(format!("{serial} running end")).await;
                                                Some(shutdown)
                                            }
                                        }
                                    }
                                    Err(error) => {
                                        trace(&settings, error.kind()).await;
                                        None
                                    }
                                };
                                let _ = client.close().await;
                                #[cfg(feature = "lifecycle-trace")]
                                label(format!("{serial} client closed")).await;
                                if let Some(shutdown) = stopped {
                                    return Ok(shutdown);
                                }
                            }
                            Err(error) => {
                                let message = format!("{:?}", error.kind());
                                if message != reported {
                                    trace(&settings, error.kind()).await;
                                    reported = message;
                                }
                            }
                        }
                        let delay =
                            crate::time::delay(Duration::from_secs(retry));
                        retry = (retry * 2).min(consts::RETRY_LIMIT_SECONDS);
                        futures::pin_mut!(delay);
                        if let Either::Right((shutdown, _)) =
                            select(delay, &mut stop).await
                        {
                            return Ok(shutdown.unwrap_or(true));
                        }
                    }
                }
                .await;
                // 교시: "컨트롤러 종료 시 자동으로 제거되도록 하라."
                // Global Stop seals HTTP first and then closes the account owner.
                // Ordinary retirement releases only this invocation's lease.
                #[cfg(feature = "accounts")]
                if !matches!(result, Ok(true))
                    && let Some(account) = account
                {
                    account.close().await?;
                }
                result.map(|_| ())
            }
            .await;
            #[cfg(feature = "lifecycle-trace")]
            label(format!("{serial} resident end {}", result.is_ok())).await;
            if let Err(error) = result {
                trace(&settings, error.kind()).await;
            }
        }
    }
    cfg_select! {
        not(all(windows, feature = "lifecycle")) => {
            let _ = stopped.close().await;
        }
        _ => {}
    }
}
