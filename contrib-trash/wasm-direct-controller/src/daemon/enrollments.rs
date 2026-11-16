//! Registration work and its first report answer belong to one queue owner.
use super::{State, consts};
use crate::task::{LocalJoinHandle, spawn_local};
use alloc::{
    collections::BTreeMap,
    rc::Rc,
    string::{String, ToString},
    vec::Vec,
};
use serde_json::{Value, json};
use wasm_direct_console::User;
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::RawFd,
    futures,
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

#[derive(Copy, Clone)]
pub(super) struct Enrollments {
    commands: TypedTx<Command, RawFd>,
}

pub(super) enum Command {
    Begin(User, String, bool, TypedTx<Result<bool>>),
    Read(String, TypedTx<Result<Value>>),
    #[cfg(feature = "relay")]
    Registered(String, u64, Result<()>),
    #[cfg(feature = "inventory")]
    Discover(User, TypedTx<bool>),
    #[cfg(feature = "inventory")]
    Discovered(String),
    Report(String, u64, Result<()>, TypedTx<bool>),
    Cancel(TypedTx<bool>),
    Close(TypedTx<bool>),
}

struct Enrollment {
    user: User,
    token: String,
    attempt: u64,
    generation: Option<u64>,
    value: Option<Value>,
    replies: Vec<TypedTx<Result<Value>>>,
}

impl Enrollments {
    // 교시: "브라우저에서 한번 로그인한 후로는 브라우저를 닫아도
    // 컨트롤러 서버와 직접 통신하여 상태를 갱신하거나 제어할 수 있어야 한다."
    pub async fn open() -> Result<(Self, crate::task::Start<Rc<State>>)> {
        let (commands, work) =
            crate::task::deferred(consts::REQUESTS, run).await?;
        Ok((Self { commands }, work))
    }

    pub async fn begin(
        &self,
        user: User,
        token: String,
        discover: bool,
    ) -> Result<()> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let result = match self
            .commands
            .send(Command::Begin(user, token, discover, reply.tx))
            .await
        {
            Ok(()) => crate::task::receive(&reply.rx).await?,
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        result?;
        closed
    }

    pub async fn read(&self, subject: String) -> Result<Value> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let result =
            match self.commands.send(Command::Read(subject, reply.tx)).await {
                Ok(()) => crate::task::receive(&reply.rx).await?,
                Err(error) => Err(error),
            };
        let closed = reply.rx.close().await;
        let value = result?;
        closed?;
        Ok(value)
    }

    // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
    #[cfg(feature = "inventory")]
    pub async fn discover(&self, user: User) -> Result<()> {
        self.control(|reply| Command::Discover(user, reply)).await
    }

    async fn control(
        &self,
        command: impl FnOnce(TypedTx<bool>) -> Command,
    ) -> Result<()> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let result = match self.commands.send(command(reply.tx)).await {
            Ok(()) => crate::task::receive(&reply.rx).await,
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        result?;
        closed
    }

    pub async fn report(
        &self,
        subject: String,
        generation: u64,
        result: Result<()>,
    ) -> Result<()> {
        self.control(|reply| {
            Command::Report(subject, generation, result, reply)
        })
        .await
    }

    pub async fn cancel(&self) -> Result<()> {
        self.control(Command::Cancel).await
    }

    pub async fn close(&self) -> Result<()> {
        self.control(Command::Close).await
    }
}

// 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
// Each one-shot CQ completes on its own retirement task, so a submitter that
// reads its CQ late keeps this owner receiving its next SQ.
fn answer<T: Send + Unpin + 'static>(
    retiring: &mut crate::task::Retiring,
    reply: TypedTx<T>,
    value: T,
) {
    retiring.push(async move {
        let _ = reply.send(value).await;
        let _ = reply.close().await;
        Ok(())
    });
}

async fn complete(
    state: &State,
    retiring: &mut crate::task::Retiring,
    enrollment: &mut Enrollment,
    result: Result<()>,
) {
    let value = match state.ledger.document(&enrollment.user).await {
        Ok(document) => json!({"user":enrollment.user,"document":document,
            "controllerId":state.identity.id,"remoteRegistered":result.is_ok(),
            "cloudError":result.err().map(|error|error.to_string())}),
        Err(error) => json!({"error":error.to_string()}),
    };
    for reply in core::mem::take(&mut enrollment.replies) {
        answer(retiring, reply, Ok(value.clone()));
    }
    enrollment.value = Some(value);
}

// 교시: "인지가능한 모든 리소스를 등록해야 하므로" "모두 즉각 반응하고"
#[cfg(feature = "inventory")]
fn discover(
    state: &Rc<State>,
    commands: &TypedPipe2<Command>,
    discoveries: &mut BTreeMap<String, LocalJoinHandle<()>>,
    user: &User,
) {
    if state.settings.subsystems.inventory()
        && !discoveries.contains_key(&user.sub)
    {
        let resident = state.clone();
        let discovery_user = user.clone();
        let completed = commands.tx.detach();
        let subject = user.sub.clone();
        let work = spawn_local(async move {
            match resident.discover(&discovery_user).await {
                Ok(_) => {
                    let _ = resident.wake.notify().await;
                }
                Err(error) => {
                    if let Some(diagnostics) = &resident.settings.diagnostics {
                        let _ = diagnostics
                            .write(
                                crate::platform::DiagnosticLevel::Error,
                                format_args!("resource discovery: {error}"),
                            )
                            .await;
                    }
                }
            }
            let _ = completed.send(Command::Discovered(subject)).await;
        });
        discoveries.insert(user.sub.clone(), work);
    }
}

pub(super) async fn run(
    state: Rc<State>,
    commands: TypedPipe2<Command>,
) -> Result<()> {
    let mut entries = BTreeMap::<String, Enrollment>::new();
    let mut registrations = BTreeMap::<u64, LocalJoinHandle<()>>::new();
    let mut retiring = crate::task::Retiring::new();
    #[cfg(feature = "relay")]
    let mut next_attempt = 0_u64;
    let mut cancelled = false;
    let mut closing = None;
    #[cfg(feature = "inventory")]
    let mut discoveries = BTreeMap::<String, LocalJoinHandle<()>>::new();
    let result = async {
        loop {
            retiring.reap().await;
            match commands.rx.next().await? {
                #[cfg(feature = "inventory")]
                Command::Discover(user, reply) => {
                    if !cancelled && closing.is_none() {
                        discover(&state, &commands, &mut discoveries, &user);
                    }
                    answer(&mut retiring, reply, true);
                }
                Command::Begin(user, token, discover, reply) => {
                    if cancelled {
                        answer(
                            &mut retiring,
                            reply,
                            Err(ErrorKind::Interrupted.into()),
                        );
                        continue;
                    }
                    cfg_select! {
                        feature = "inventory" => {
                            if discover {
                                self::discover(
                                    &state,
                                    &commands,
                                    &mut discoveries,
                                    &user,
                                );
                            }
                        }
                        _ => {
                            let _ = discover;
                        }
                    }
                    // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며,
                    // 콘솔은 stateless frontend 일 뿐이다."
                    if state.settings.subsystems.accounts()
                        || !state.settings.subsystems.relay()
                    {
                        answer(&mut retiring, reply, Ok(true));
                        continue;
                    }
                    // 교시: "각 서브시스템은 반드시 cfg feature 로 gated 되어야
                    // 한다."
                    #[cfg(feature = "relay")]
                    {
                        if entries.get(&user.sub).is_some_and(|entry| {
                            entry.value.is_none() && entry.token == token
                        }) {
                            answer(&mut retiring, reply, Ok(true));
                            continue;
                        }
                        // 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당
                        // 계정에 등록된다. 이 정보는 로컬 컨트롤러에 있다."
                        let replies = entries
                            .remove(&user.sub)
                            .map(|entry| entry.replies)
                            .unwrap_or_default();
                        next_attempt = next_attempt.wrapping_add(1);
                        while registrations.contains_key(&next_attempt) {
                            next_attempt = next_attempt.wrapping_add(1);
                        }
                        let attempt = next_attempt;
                        let registered = commands.tx.detach();
                        let resident = state.clone();
                        let subject = user.sub.clone();
                        let current_token = token.clone();
                        let work = spawn_local(async move {
                            let result = crate::relay::register(
                                &resident.settings,
                                &resident.identity,
                                &token,
                            )
                            .await;
                            let _ = registered
                                .send(Command::Registered(
                                    subject, attempt, result,
                                ))
                                .await;
                        });
                        registrations.insert(attempt, work);
                        entries.insert(
                            user.sub.clone(),
                            Enrollment {
                                user,
                                token: current_token,
                                attempt,
                                generation: None,
                                value: None,
                                replies,
                            },
                        );
                        answer(&mut retiring, reply, Ok(true));
                    }
                }
                Command::Read(subject, reply) => {
                    match entries.get_mut(&subject) {
                        Some(entry) => match &entry.value {
                            Some(value) => {
                                answer(&mut retiring, reply, Ok(value.clone()))
                            }
                            None => entry.replies.push(reply),
                        },
                        None => answer(
                            &mut retiring,
                            reply,
                            Err(ErrorKind::NotFound.into()),
                        ),
                    }
                }
                #[cfg(feature = "inventory")]
                Command::Discovered(subject) => {
                    if let Some(work) = discoveries.remove(&subject) {
                        retiring.push(async move {
                            work.busy_join().await;
                            Ok(())
                        });
                    }
                }
                #[cfg(feature = "relay")]
                Command::Registered(subject, attempt, registration) => {
                    if let Some(work) = registrations.remove(&attempt) {
                        retiring.push(async move {
                            work.busy_join().await;
                            Ok(())
                        });
                    }
                    if let Some(entry) = entries.get_mut(&subject)
                        && entry.attempt == attempt
                    {
                        let registered = if cancelled {
                            Err(ErrorKind::Interrupted.into())
                        } else {
                            registration
                        };
                        match registered {
                            Ok(()) => {
                                let user = entry.user.clone();
                                let generation = state
                                    .ledger
                                    .update(move |ledger| {
                                        ledger.connect(&user)?;
                                        Ok(ledger.cloud_generation(&user.sub))
                                    })
                                    .await;
                                match generation {
                                    Ok(generation) => {
                                        entry.generation = Some(generation)
                                    }
                                    Err(error) => {
                                        complete(
                                            &state,
                                            &mut retiring,
                                            entry,
                                            Err(error),
                                        )
                                        .await
                                    }
                                }
                            }
                            Err(error) => {
                                complete(
                                    &state,
                                    &mut retiring,
                                    entry,
                                    Err(error),
                                )
                                .await
                            }
                        }
                        let _ = state.wake.notify().await;
                    }
                }
                Command::Report(subject, generation, result, reply) => {
                    if let Some(entry) = entries.get_mut(&subject)
                        && entry.generation == Some(generation)
                        && entry.value.is_none()
                    {
                        complete(&state, &mut retiring, entry, result).await;
                    }
                    answer(&mut retiring, reply, true);
                }
                Command::Cancel(reply) => {
                    cancelled = true;
                    for entry in entries
                        .values_mut()
                        .filter(|entry| entry.value.is_none())
                    {
                        complete(
                            &state,
                            &mut retiring,
                            entry,
                            Err(ErrorKind::Interrupted.into()),
                        )
                        .await;
                    }
                    answer(&mut retiring, reply, true);
                }
                Command::Close(reply) => {
                    // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트
                    // 기능으로 컨트롤러를 무중단 배포하라."
                    // A stopping resident ends the registrations and
                    // discoveries in flight, so this close answers at once and
                    // the successor registers and discovers on its own.
                    for (_, work) in core::mem::take(&mut registrations) {
                        if !futures::future::FusedFuture::is_terminated(&work) {
                            work.abort();
                        }
                    }
                    #[cfg(feature = "inventory")]
                    for (_, work) in core::mem::take(&mut discoveries) {
                        if !futures::future::FusedFuture::is_terminated(&work) {
                            work.abort();
                        }
                    }
                    closing = Some(reply);
                }
            }
            let discoveries_done = cfg_select! {
                feature = "inventory" => discoveries.is_empty(),
                _ => true,
            };
            if closing.is_some() && registrations.is_empty() && discoveries_done
            {
                answer(&mut retiring, closing.take().unwrap(), true);
                return Ok(());
            }
        }
    }
    .await;
    let retired = retiring.close().await;
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    result.and(retired).and(read).and(write)
}
