//! Registration work and its first report answer belong to one queue owner.
use super::{State, consts};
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
    future::{LocalJoinHandle, spawn_local},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

#[derive(Clone, Copy)]
pub(super) struct Enrollments {
    commands: TypedTx<Command, RawFd>,
}

pub(super) enum Command {
    Begin(User, String, TypedTx<Result<bool>>),
    Read(String, TypedTx<Result<Value>>),
    Registered(String, Result<()>),
    Report(String, u64, Result<()>, TypedTx<bool>),
    Cancel(TypedTx<bool>),
    Close(TypedTx<bool>),
}

struct Enrollment {
    user: User,
    generation: Option<u64>,
    value: Option<Value>,
    replies: Vec<TypedTx<Result<Value>>>,
    work: Option<LocalJoinHandle<()>>,
}

impl Enrollments {
    // 교시: "브라우저에서 한번 로그인한 후로는 브라우저를 닫아도
    // 컨트롤러 서버와 직접 통신하여 상태를 갱신하거나 제어할 수 있어야 한다."
    pub async fn open() -> Result<(Self, TypedPipe2<Command>)> {
        let commands = builtins::pipe::pipe2(consts::REQUESTS).await?;
        Ok((
            Self {
                commands: commands.tx.detach(),
            },
            commands,
        ))
    }

    pub async fn begin(&self, user: User, token: String) -> Result<()> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let result = match self
            .commands
            .send(Command::Begin(user, token, reply.tx))
            .await
        {
            Ok(()) => reply.rx.next().await?,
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
                Ok(()) => reply.rx.next().await?,
                Err(error) => Err(error),
            };
        let closed = reply.rx.close().await;
        let value = result?;
        closed?;
        Ok(value)
    }

    async fn control(
        &self,
        command: impl FnOnce(TypedTx<bool>) -> Command,
    ) -> Result<()> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let result = match self.commands.send(command(reply.tx)).await {
            Ok(()) => reply.rx.next().await,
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

async fn answer<T: Send + Unpin>(reply: TypedTx<T>, value: T) {
    let _ = reply.send(value).await;
    let _ = reply.close().await;
}

async fn complete(
    state: &State,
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
        answer(reply, Ok(value.clone())).await;
    }
    enrollment.value = Some(value);
}

pub(super) async fn run(
    state: Rc<State>,
    commands: TypedPipe2<Command>,
) -> Result<()> {
    let mut entries = BTreeMap::<String, Enrollment>::new();
    let mut cancelled = false;
    let mut closing = None;
    let result = async {
        loop {
            match commands.rx.next().await? {
                Command::Begin(user, token, reply) => {
                    if cancelled {
                        answer(reply, Err(ErrorKind::Interrupted.into())).await;
                        continue;
                    }
                    if entries
                        .get(&user.sub)
                        .is_some_and(|entry| entry.value.is_none())
                    {
                        answer(reply, Ok(true)).await;
                        continue;
                    }
                    let registered = commands.tx.detach();
                    let resident = state.clone();
                    let subject = user.sub.clone();
                    let work = spawn_local(async move {
                        let result = crate::relay::register(
                            &resident.settings,
                            &resident.identity,
                            &token,
                        )
                        .await;
                        let _ = registered
                            .send(Command::Registered(subject, result))
                            .await;
                    });
                    entries.insert(
                        user.sub.clone(),
                        Enrollment {
                            user,
                            generation: None,
                            value: None,
                            replies: Vec::new(),
                            work: Some(work),
                        },
                    );
                    answer(reply, Ok(true)).await;
                }
                Command::Read(subject, reply) => {
                    match entries.get_mut(&subject) {
                        Some(entry) => match &entry.value {
                            Some(value) => {
                                answer(reply, Ok(value.clone())).await
                            }
                            None => entry.replies.push(reply),
                        },
                        None => {
                            answer(reply, Err(ErrorKind::NotFound.into())).await
                        }
                    }
                }
                Command::Registered(subject, registration) => {
                    if let Some(entry) = entries.get_mut(&subject) {
                        if let Some(work) = entry.work.take() {
                            work.await;
                        }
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
                                        complete(&state, entry, Err(error))
                                            .await
                                    }
                                }
                            }
                            Err(error) => {
                                complete(&state, entry, Err(error)).await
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
                        complete(&state, entry, result).await;
                    }
                    answer(reply, true).await;
                }
                Command::Cancel(reply) => {
                    cancelled = true;
                    for entry in entries
                        .values_mut()
                        .filter(|entry| entry.value.is_none())
                    {
                        complete(
                            &state,
                            entry,
                            Err(ErrorKind::Interrupted.into()),
                        )
                        .await;
                    }
                    answer(reply, true).await;
                }
                Command::Close(reply) => {
                    closing = Some(reply);
                }
            }
            if closing.is_some()
                && entries.values().all(|entry| entry.work.is_none())
            {
                answer(closing.take().unwrap(), true).await;
                return Ok(());
            }
        }
    }
    .await;
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    result.and(read).and(write)
}
