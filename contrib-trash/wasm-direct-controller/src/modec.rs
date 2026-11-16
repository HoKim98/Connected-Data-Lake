//! Resident channel workers, with the same ownership as desktop::Sessions.
//! Explicit start/stop records and channel data live in wasm-direct-fs.

use ::modec::{
    activity::Activity,
    settings::{Edit, Settings},
};
use alloc::{
    boxed::Box,
    collections::BTreeMap,
    format,
    rc::Rc,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use core::cell::{Cell, RefCell};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wasm_direct_console::{
    control::{digest, valid_id},
    storage,
};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    fd::RawFd,
    future::{LocalJoinHandle, spawn_local},
    futures::{FutureExt, channel::oneshot, future::Shared},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};
use wasm_direct_fs::Filesystem;

use self::consts::{REPLIES, REQUESTS};

mod consts;
mod service;
mod talk;
pub use service::Bindings;
use service::Service;

type Reply<T> = TypedTx<Result<T>>;
type Change =
    Box<dyn FnOnce(&mut BTreeMap<String, Record>) -> Result<()> + Send>;
#[cfg(target_os = "linux")]
pub use service::subsystem::{command as channel_command, worker};

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Control {
    // 교시: "채널에는 응답을 시험할 기능이 존재해야 한다."
    Talk {
        text: String,
        message: String,
    },
    Read {
        message: String,
    },
    Settings,
    Preview {
        contents: String,
    },
    Configure {
        settings: Settings,
    },
    Edit {
        edit: Edit,
    },
    Credential {
        id: String,
        value: String,
    },
    Start {
        bindings: Bindings,
    },
    Resume {
        id: String,
    },
    Stop {
        id: String,
    },
    Command {
        id: String,
        command: ::modec::service::Control,
    },
    Status,
    Activity {
        channel: Option<String>,
        after: Option<String>,
    },
    Retry {
        message: String,
        reason: String,
    },
    Attachment {
        message: String,
        index: usize,
        offset: u64,
        length: u64,
    },
}

#[derive(Clone, Deserialize, Serialize)]
struct Record {
    identity: ::modec::channel::Identity,
    bindings: Bindings,
    enabled: bool,
    error: Option<String>,
}

#[derive(Clone)]
struct Live {
    service: Rc<Service>,
    done: Shared<oneshot::Receiver<()>>,
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
// The publishing task owns every services.json read-modify-write in
// submission order.
enum Publish {
    Update(Filesystem, String, Change, Reply<()>),
    Close(Reply<()>),
}

// 교시: "채널에는 응답을 시험할 기능이 존재해야 한다."
// The talking task answers one channel test at a time.
struct Spoken {
    settings: crate::Settings,
    subject: String,
    text: String,
    message: String,
}

enum Talk {
    Run(Box<Spoken>, Reply<Value>),
    Close(Reply<()>),
}

// 교시: "해당 작업담당자 task 를 전용으로 만들어 작업을 비동기
// 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
// The starting task opens, stops, restores and closes channels one at a
// time.
struct Opening {
    settings: crate::Settings,
    fs: Filesystem,
    subject: String,
    bindings: Bindings,
    identity: Option<::modec::channel::Identity>,
}

enum Command {
    Start(Box<Opening>, Reply<Value>),
    Stop(Filesystem, String, String, Reply<Value>),
    Restore(Box<crate::Settings>, String, Reply<()>),
    Close(Reply<()>),
}

#[derive(Default)]
struct Channels {
    workers: RefCell<Vec<LocalJoinHandle<()>>>,
    active: Rc<RefCell<BTreeMap<(String, String), Live>>>,
    closed: Cell<bool>,
}

// 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
// 서브시스템이기도 하다."
pub struct Sessions {
    channels: Rc<Channels>,
    starting: TypedTx<Command, RawFd>,
    publishing: TypedTx<Publish, RawFd>,
    talking: TypedTx<Talk, RawFd>,
    works: RefCell<Vec<LocalJoinHandle<Result<()>>>>,
}

fn path(subject: &str) -> String {
    format!("users/{}/modec/services.json", digest(subject.as_bytes()))
}

async fn records(
    fs: Filesystem,
    subject: &str,
) -> Result<BTreeMap<String, Record>> {
    Ok(storage::read(fs, &path(subject))
        .await?
        .0
        .unwrap_or_default())
}

// 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
async fn request<C: Send + Unpin + 'static, T: Send + Unpin>(
    commands: &TypedTx<C, RawFd>,
    command: impl FnOnce(Reply<T>) -> C,
) -> Result<T> {
    let response = builtins::pipe::pipe2(REPLIES).await?;
    let answer = match commands.send(command(response.tx)).await {
        Ok(()) => crate::task::receive(&response.rx).await,
        Err(error) => Err(error),
    };
    let closed = response.rx.close().await;
    let answer = answer??;
    closed?;
    Ok(answer)
}

async fn update(
    fs: Filesystem,
    subject: &str,
    publishing: &TypedTx<Publish, RawFd>,
    change: impl FnOnce(&mut BTreeMap<String, Record>) -> Result<()>
    + Send
    + 'static,
) -> Result<()> {
    let subject = subject.to_string();
    let change: Change = Box::new(change);
    request(publishing, |reply| {
        Publish::Update(fs, subject, change, reply)
    })
    .await
}

async fn publish(fs: Filesystem, subject: &str, change: Change) -> Result<()> {
    let path = path(subject);
    let (previous, key) = storage::read(fs, &path).await?;
    let mut rows = previous.unwrap_or_default();
    change(&mut rows)?;
    storage::write(fs, &path, &rows, key.as_deref()).await
}

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
async fn publisher(commands: TypedPipe2<Publish>) -> Result<()> {
    let mut retiring = crate::task::Retiring::new();
    let answer = loop {
        retiring.reap().await;
        match commands.rx.next().await {
            Ok(Publish::Update(fs, subject, change, reply)) => {
                let result = publish(fs, &subject, change).await;
                retiring.complete(reply, result);
            }
            Ok(Publish::Close(reply)) => {
                retiring.complete(reply, Ok(()));
                break Ok(());
            }
            Err(error) => break Err(error),
        }
    };
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    answer.and(retiring.close().await).and(read).and(write)
}

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
async fn talker(commands: TypedPipe2<Talk>) -> Result<()> {
    let mut retiring = crate::task::Retiring::new();
    let answer = loop {
        retiring.reap().await;
        match commands.rx.next().await {
            Ok(Talk::Run(spoken, reply)) => {
                let Spoken {
                    settings,
                    subject,
                    text,
                    message,
                } = *spoken;
                let result =
                    talk::run(&settings, &subject, text, message).await;
                retiring.complete(reply, result);
            }
            Ok(Talk::Close(reply)) => {
                retiring.complete(reply, Ok(()));
                break Ok(());
            }
            Err(error) => break Err(error),
        }
    };
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    answer.and(retiring.close().await).and(read).and(write)
}

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
async fn starter(
    channels: Rc<Channels>,
    publishing: TypedTx<Publish, RawFd>,
    commands: TypedPipe2<Command>,
) -> Result<()> {
    let mut retiring = crate::task::Retiring::new();
    let answer = loop {
        retiring.reap().await;
        match commands.rx.next().await {
            Ok(Command::Start(opening, reply)) => {
                let Opening {
                    settings,
                    fs,
                    subject,
                    bindings,
                    identity,
                } = *opening;
                let opening = Service::open_managed(
                    &settings,
                    fs,
                    &subject,
                    bindings.clone(),
                );
                let result = match identity {
                    Some(identity) => {
                        channels
                            .opened(
                                fs,
                                &subject,
                                bindings,
                                Channels::bound(identity, opening),
                                &publishing,
                            )
                            .await
                    }
                    None => {
                        channels
                            .opened(
                                fs,
                                &subject,
                                bindings,
                                opening,
                                &publishing,
                            )
                            .await
                    }
                };
                retiring.complete(reply, result);
            }
            Ok(Command::Stop(fs, subject, id, reply)) => {
                let result =
                    channels.stop(fs, &subject, &id, &publishing).await;
                retiring.complete(reply, result);
            }
            Ok(Command::Restore(settings, owner, reply)) => {
                let result =
                    channels.restore(&settings, &owner, &publishing).await;
                retiring.complete(reply, result);
            }
            Ok(Command::Close(reply)) => {
                channels.close().await;
                retiring.complete(reply, Ok(()));
                break Ok(());
            }
            Err(error) => break Err(error),
        }
    };
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    answer.and(retiring.close().await).and(read).and(write)
}

impl Sessions {
    pub async fn open() -> Result<Self> {
        let channels = Rc::new(Channels::default());
        let (publishing, published) =
            crate::task::owner(REQUESTS, publisher).await?;
        let (talking, talked) = crate::task::owner(REQUESTS, talker).await?;
        let owned = channels.clone();
        let (starting, started) =
            crate::task::owner(REQUESTS, move |commands| {
                starter(owned, publishing, commands)
            })
            .await?;
        Ok(Self {
            channels,
            starting,
            publishing,
            talking,
            works: RefCell::new(vec![published, talked, started]),
        })
    }

    pub async fn dispatch(
        &self,
        fs: Filesystem,
        subject: &str,
        command: Control,
        settings: &crate::Settings,
    ) -> Result<Value> {
        if subject.is_empty() || self.channels.closed.get() {
            bail!(PermissionDenied, "channel owner is unavailable");
        }
        match command {
            Control::Talk { text, message } => {
                let spoken = Box::new(Spoken {
                    settings: settings.clone(),
                    subject: subject.into(),
                    text,
                    message,
                });
                request(&self.talking, |reply| Talk::Run(spoken, reply)).await
            }
            Control::Read { message } => {
                talk::read(fs, subject, &message).await
            }
            Control::Settings => {
                // 교시: "마이그레이션은 모두 일회성으로 실시하고,
                // 코드를 남기지 않는다."
                Ok(serde_json::to_value(Settings::read(fs, subject).await?)?)
            }
            Control::Preview { contents } => Ok(serde_json::to_value(
                Settings::preview(contents.as_bytes())?,
            )?),
            Control::Configure { settings } => {
                Ok(serde_json::to_value(settings.save(fs, subject).await?)?)
            }
            Control::Edit { edit } => Ok(serde_json::to_value(
                Settings::edit(fs, subject, &edit).await?,
            )?),
            Control::Credential { id, value } => {
                if !valid_id(&id)
                    || value.is_empty()
                    || value.len() > 2048
                    || value.chars().any(char::is_control)
                {
                    bail!(InvalidInput, "invalid channel credential");
                }
                let path = format!(
                    "users/{}/modec/credentials/{id}",
                    digest(subject.as_bytes())
                );
                fs.write(&path, value.as_bytes()).await?;
                fs.flush().await?;
                Ok(json!({"id":id}))
            }
            Control::Start { mut bindings } => {
                if let Some(credential) = bindings.credential() {
                    if !valid_id(credential) {
                        bail!(
                            InvalidInput,
                            "channel credential identity required"
                        );
                    }
                    *credential = format!(
                        "users/{}/modec/credentials/{}",
                        digest(subject.as_bytes()),
                        credential
                    );
                }
                let opening = Box::new(Opening {
                    settings: settings.clone(),
                    fs,
                    subject: subject.into(),
                    bindings,
                    identity: None,
                });
                request(&self.starting, |reply| Command::Start(opening, reply))
                    .await
            }
            Control::Resume { id } => {
                if !valid_id(&id) {
                    bail!(InvalidInput, "invalid channel identity");
                }
                let record = records(fs, subject)
                    .await?
                    .remove(&id)
                    .ok_or(ErrorKind::NotFound)?;
                let opening = Box::new(Opening {
                    settings: settings.clone(),
                    fs,
                    subject: subject.into(),
                    bindings: record.bindings,
                    identity: Some(record.identity),
                });
                request(&self.starting, |reply| Command::Start(opening, reply))
                    .await
            }
            Control::Stop { id } => {
                let subject = subject.to_string();
                request(&self.starting, |reply| {
                    Command::Stop(fs, subject, id, reply)
                })
                .await
            }
            Control::Command { id, command } => {
                if !valid_id(&id) {
                    bail!(InvalidInput, "invalid channel identity");
                }
                let live = self
                    .channels
                    .active
                    .borrow()
                    .get(&(subject.into(), id))
                    .cloned()
                    .ok_or(ErrorKind::NotFound)?;
                live.service.control(command).await
            }
            Control::Status => self.channels.status(fs, subject).await,
            Control::Retry { message, reason } => {
                let (request, message) =
                    Activity::retry(fs, subject, &message, &reason).await?;
                let id = ::modec::activity::channel_id(
                    &request.transport,
                    &request.account,
                )?;
                if let Some(live) =
                    self.channels.active.borrow().get(&(subject.into(), id))
                {
                    live.service.wake();
                }
                Ok(serde_json::to_value(message)?)
            }
            Control::Attachment {
                message,
                index,
                offset,
                length,
            } => {
                if !valid_id(&message) || length > 1024 * 1024 {
                    bail!(InvalidInput, "invalid attachment read");
                }
                let file = ::modec::attachment::Attachment::open(
                    fs, subject, &message, index,
                )
                .await?;
                if offset
                    .checked_add(length)
                    .is_none_or(|end| end > file.file().bytes)
                {
                    bail!(InvalidInput, "attachment read is outside its range");
                }
                let bytes = file.read(offset, length).await?;
                Ok(
                    json!({"offset":offset,"size":file.file().bytes,"contents":STANDARD.encode(bytes)}),
                )
            }
            Control::Activity { channel, after } => {
                if [channel.as_deref(), after.as_deref()]
                    .into_iter()
                    .flatten()
                    .any(|id| !valid_id(id))
                {
                    bail!(InvalidInput, "invalid channel address");
                }
                Ok(serde_json::to_value(
                    Activity::read(
                        fs,
                        subject,
                        channel.as_deref(),
                        after.as_deref(),
                    )
                    .await?,
                )?)
            }
        }
    }

    /// A controller restart restores only services explicitly enabled before
    /// it.
    pub async fn restore(
        &self,
        settings: &crate::Settings,
        owners: &[String],
    ) -> Result<()> {
        // A stop or start submitted between two owners takes its turn in
        // the same starting queue.
        for owner in owners {
            let restored = Box::new(settings.clone());
            let owner = owner.clone();
            request(&self.starting, |reply| {
                Command::Restore(restored, owner, reply)
            })
            .await?;
        }
        Ok(())
    }

    pub async fn close(&self) {
        self.channels.closed.set(true);
        let started = request(&self.starting, Command::Close).await;
        let talked = request(&self.talking, Talk::Close).await;
        let published = request(&self.publishing, Publish::Close).await;
        let mut answer = started.and(talked).and(published);
        let works = core::mem::take(&mut *self.works.borrow_mut());
        for work in works {
            answer = answer.and(work.await);
        }
        if let Err(error) = answer {
            crate::relay::trace(format_args!("channel owner: {error}"));
        }
    }
}

impl Channels {
    async fn opened(
        &self,
        fs: Filesystem,
        subject: &str,
        bindings: Bindings,
        opening: impl core::future::Future<Output = Result<Service>>,
        publishing: &TypedTx<Publish, RawFd>,
    ) -> Result<Value> {
        if self.closed.get() {
            bail!(Interrupted, "channel host is closing");
        }
        // Reject invalid process bindings before publishing an enabled service.
        // Use the same check as the worker that will own these processes.
        bindings.check()?;
        // An already owned serial port cannot be opened a second time. Check
        // the saved identity before polling its exclusively opening future.
        if let Some(identity) = bindings.identity() {
            let id = ::modec::activity::channel_id(
                &identity.transport,
                &identity.account,
            )?;
            if self
                .active
                .borrow()
                .contains_key(&(subject.into(), id.clone()))
            {
                let rows = records(fs, subject).await?;
                if rows.get(&id).is_none_or(|row| row.bindings != bindings) {
                    bail!(
                        AlreadyExists,
                        "stop the channel before changing its runtime bindings"
                    );
                }
                return self.status(fs, subject).await;
            }
        }
        let service = opening.await?;
        if self.closed.get() {
            service.discard().await;
            bail!(Interrupted, "channel host is closing");
        }
        self.register(fs, subject, bindings, service, publishing)
            .await
    }

    async fn bound(
        identity: ::modec::channel::Identity,
        opening: impl core::future::Future<Output = Result<Service>>,
    ) -> Result<Service> {
        let service = opening.await?;
        if service.status().identity != identity {
            service.discard().await;
            bail!(
                PermissionDenied,
                "credential identifies a different channel account"
            );
        }
        Ok(service)
    }

    async fn register(
        &self,
        fs: Filesystem,
        subject: &str,
        bindings: Bindings,
        service: Service,
        publishing: &TypedTx<Publish, RawFd>,
    ) -> Result<Value> {
        // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며"
        let registered: Result<_> = async {
            let identity = service.status().identity;
            let id = ::modec::activity::channel_id(
                &identity.transport,
                &identity.account,
            )?;
            let key = (subject.into(), id.clone());
            let exists = self.active.borrow().contains_key(&key);
            if exists {
                let rows = records(fs, subject).await?;
                if rows.get(&id).is_none_or(|row| row.bindings != bindings) {
                    bail!(
                        AlreadyExists,
                        "stop the channel before changing its runtime bindings"
                    );
                }
                return Ok(None);
            }
            let channel = id.clone();
            update(fs, subject, publishing, move |rows| {
                rows.insert(
                    channel,
                    Record {
                        identity,
                        bindings,
                        enabled: true,
                        error: None,
                    },
                );
                Ok(())
            })
            .await?;
            Ok(Some((id, key)))
        }
        .await;
        let (id, key) = match registered {
            Ok(Some(identity)) => identity,
            result => {
                service.discard().await;
                result?;
                return self.status(fs, subject).await;
            }
        };
        let service = Rc::new(service);
        let (completed, done) = oneshot::channel();
        self.active.borrow_mut().insert(
            key.clone(),
            Live {
                service: service.clone(),
                done: done.shared(),
            },
        );
        let active = self.active.clone();
        let publishing = *publishing;
        let owner = subject.to_string();
        let mut workers = self.workers.take();
        crate::task::reap(&mut workers).await;
        *self.workers.borrow_mut() = workers;
        let work = spawn_local(async move {
            let error =
                service.serve().await.err().map(|error| error.to_string());
            let saved = update(fs, &owner, &publishing, move |rows| {
                if let Some(row) = rows.get_mut(&id) {
                    row.error = error;
                }
                Ok(())
            })
            .await;
            if let Err(error) = saved {
                crate::relay::trace(format_args!("channel result: {error}"));
            }
            active.borrow_mut().remove(&key);
            let _ = completed.send(());
        });
        self.workers.borrow_mut().push(work);
        self.status(fs, subject).await
    }

    async fn status(&self, fs: Filesystem, subject: &str) -> Result<Value> {
        let rows = records(fs, subject).await?;
        let settings = Settings::read(fs, subject).await?;
        let active = self.active.borrow();
        Ok(
            json!({"providers":Service::providers(),"channels":rows.iter().map(|(id,row)| {
            let status = active.get(&(subject.into(), id.clone())).map(|live| live.service.status());
            let name = settings.config.as_ref()
                .and_then(|config| config.contact(&row.identity.transport, &row.identity.account))
                .map_or("", |contact| contact.name.as_str());
            json!({"id":id,"identity":row.identity,"name":name,"enabled":row.enabled,
                "running":status.as_ref().is_some_and(|value| value.running),
                "connected":status.as_ref().is_some_and(|value| value.connected),"error":row.error})
        }).collect::<Vec<_>>()}),
        )
    }

    async fn stop(
        &self,
        fs: Filesystem,
        subject: &str,
        id: &str,
        publishing: &TypedTx<Publish, RawFd>,
    ) -> Result<Value> {
        if !valid_id(id) {
            bail!(InvalidInput, "invalid channel identity");
        }
        let channel = id.to_string();
        update(fs, subject, publishing, move |rows| {
            rows.get_mut(&channel).ok_or(ErrorKind::NotFound)?.enabled = false;
            Ok(())
        })
        .await?;
        let live = self
            .active
            .borrow()
            .get(&(subject.into(), id.into()))
            .cloned();
        if let Some(live) = live {
            live.service.stop();
            live.done.await.map_err(|_| ErrorKind::Interrupted)?;
        }
        self.status(fs, subject).await
    }

    async fn restore(
        &self,
        settings: &crate::Settings,
        owner: &str,
        publishing: &TypedTx<Publish, RawFd>,
    ) -> Result<()> {
        let fs = settings.filesystem;
        for (id, _) in records(fs, owner).await? {
            if self.closed.get() {
                return Ok(());
            }
            // A stop may have completed while another channel opened.
            // Restore only the currently saved intent in this owner's turn.
            let Some(record) = records(fs, owner).await?.remove(&id) else {
                continue;
            };
            if record.enabled {
                if self
                    .active
                    .borrow()
                    .contains_key(&(owner.to_string(), id.clone()))
                {
                    continue;
                }
                let opening = Service::open_managed(
                    settings,
                    fs,
                    owner,
                    record.bindings.clone(),
                );
                if let Err(error) = self
                    .opened(
                        fs,
                        owner,
                        record.bindings,
                        Self::bound(record.identity, opening),
                        publishing,
                    )
                    .await
                {
                    if self.closed.get() {
                        return Ok(());
                    }
                    let error = error.to_string();
                    update(fs, owner, publishing, move |rows| {
                        if let Some(row) = rows.get_mut(&id) {
                            row.error = Some(error);
                        }
                        Ok(())
                    })
                    .await?;
                }
            }
        }
        Ok(())
    }

    async fn close(&self) {
        self.closed.set(true);
        for live in self.active.borrow().values() {
            live.service.stop();
        }
        let workers = core::mem::take(&mut *self.workers.borrow_mut());
        for work in workers {
            work.await;
        }
    }
}
