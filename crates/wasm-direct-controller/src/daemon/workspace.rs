//! Local workspace replies and remote collection have separate lifetimes.

mod consts;

use super::State;
use crate::task::{LocalJoinHandle, spawn_local};
use alloc::{collections::BTreeMap, format, rc::Rc, string::String, vec::Vec};
use serde_json::{Value, json};
use wasm_direct_console::{
    Document, User,
    control::{Controller, Snapshot},
    model::tenant,
    storage,
};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::RawFd,
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

pub(super) struct Workspace {
    commands: TypedTx<Command, RawFd>,
}

pub(super) enum Command {
    Read(User, String, TypedTx<Value>),
    Execute(User, String, String, Vec<u8>, TypedTx<Result<Value>>),
    Published(String, Result<Value>),
    Close(TypedTx<bool>),
}

#[derive(Default)]
struct Entry {
    document: Value,
    work: Option<LocalJoinHandle<()>>,
}

impl Workspace {
    // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
    // wasm-direct-core task spawn + pipe2 로"
    pub async fn open() -> Result<(Self, crate::task::Start<Rc<State>>)> {
        let (commands, work) =
            crate::task::deferred(consts::REQUESTS, run).await?;
        Ok((Self { commands }, work))
    }

    async fn request<T: Send + Unpin>(
        &self,
        command: impl FnOnce(TypedTx<T>) -> Command,
    ) -> Result<T> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let answer = match self.commands.send(command(reply.tx)).await {
            Ok(()) => crate::task::receive(&reply.rx).await,
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        let answer = answer?;
        closed?;
        Ok(answer)
    }

    // 교시: "해당 작업담당자 task 를 전용으로 만들어 작업을 비동기
    // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
    pub async fn execute(
        &self,
        user: &User,
        path: &str,
        method: &str,
        body: &[u8],
    ) -> Result<Value> {
        self.request(|reply| {
            Command::Execute(
                user.clone(),
                path.into(),
                method.into(),
                body.into(),
                reply,
            )
        })
        .await?
    }

    // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며, 콘솔은
    // stateless frontend 일 뿐이다."
    pub async fn read(
        &self,
        state: &State,
        user: &User,
        token: &str,
    ) -> Result<Value> {
        let mut document = self
            .request(|reply| Command::Read(user.clone(), token.into(), reply))
            .await?;
        let local = state.ledger.document(user).await?;
        if document.is_null() {
            document = serde_json::to_value(Document {
                owner: user.sub.clone(),
                ..Document::default()
            })?;
        }
        let now = builtins::clock::wall_clock_now().await?.as_second();
        let controller = &mut document["controllers"][&state.identity.id];
        if controller.is_null() {
            *controller = serde_json::to_value(Controller::default())?;
        }
        controller["info"] = serde_json::to_value(state.identity.info().await)?;
        controller["lastSeen"] = now.into();
        controller["stopped"] = false.into();
        controller["revoked"] = false.into();
        controller["snapshot"] =
            serde_json::to_value(Snapshot::from_document(&local, now))?;
        document["profile"] = serde_json::to_value(&local.profile)?;
        Ok(json!({"user":user,"profile":local.profile,"document":document}))
    }

    pub async fn close(&self) -> Result<()> {
        self.request(Command::Close).await.map(|_| ())
    }
}

fn path(subject: &str) -> String {
    format!("{}/{}.json", consts::DIRECTORY, tenant(subject))
}

// 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
async fn collect(state: &State, user: User, token: &str) -> Result<Value> {
    #[cfg(feature = "accounts")]
    let document = if state.settings.subsystems.accounts() {
        collect_accounts(state, &user, token).await?
    } else {
        collect_console(state, token).await?
    };
    #[cfg(not(feature = "accounts"))]
    let document = collect_console(state, token).await?;
    document.as_object().ok_or(ErrorKind::InvalidData)?;
    #[cfg(feature = "inventory")]
    if state.settings.subsystems.inventory() {
        let owner = user.clone();
        let catalog = document.clone();
        state
            .ledger
            .change(move |ledger| {
                let changed = crate::discovery::associate(
                    ledger.document(&owner),
                    &catalog,
                );
                Ok(((), changed))
            })
            .await?;
    }
    // 교시: "모든 데이터는 wasm-direct-fs 체계로 관리되어야 한다."
    state
        .settings
        .filesystem
        .write(&path(&user.sub), &serde_json::to_vec(&document)?)
        .await?;
    state.settings.filesystem.flush().await?;
    Ok(document)
}

async fn collect_console(state: &State, token: &str) -> Result<Value> {
    let mut workspace = crate::peer::request(
        &state.settings,
        token,
        &format!("{}/api/workspace", state.settings.config.console_origin),
        "GET",
        &[],
    )
    .await?;
    Ok(workspace["document"].take())
}

// 교시: "콘솔은 리소스 취합과 컨트롤러 중계, 그리고 관련된 필수 시설과
// UI/UX 외엔 아무 기능도 없어야 한다."
#[cfg(feature = "accounts")]
async fn collect_accounts(
    state: &State,
    user: &User,
    token: &str,
) -> Result<Value> {
    use wasm_direct_core::futures::StreamExt;

    let mut document = Document {
        owner: user.sub.clone(),
        ..Document::default()
    };
    let controllers = crate::peer::controllers(&state.settings, token).await?;
    let now = builtins::clock::wall_clock_now().await?.as_second();
    let mut pending = crate::task::Pending::new();
    for info in controllers
        .into_iter()
        .filter(|info| info.id != state.identity.id)
    {
        let settings = state.settings.clone();
        let token = token.to_string();
        let subject = user.sub.clone();
        pending.push(crate::task::run(async move {
            let url = format!("{}/{}/v1/local", consts::RELAY, info.machine);
            let value =
                crate::peer::request(&settings, &token, &url, "GET", &[])
                    .await?;
            let local: Document = serde_json::from_value(value)?;
            if local.owner != subject {
                return Err(ErrorKind::PermissionDenied.into());
            }
            Ok::<_, wasm_direct_core::error::Error>(Controller {
                info,
                last_seen: now,
                snapshot: Snapshot::from_document(&local, now),
                ..Controller::default()
            })
        }));
    }
    while let Some(controller) = pending.next().await {
        let controller = controller?;
        document
            .controllers
            .insert(controller.info.id.clone(), controller);
    }
    Ok(serde_json::to_value(document)?)
}

async fn answer<T: Send + Unpin>(reply: TypedTx<T>, value: T) {
    let _ = reply.send(value).await;
    let _ = reply.close().await;
}

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데,
// 작업이 없으면 스케줄러가 CPU를 할당하지 않고"
pub(super) async fn run(
    state: Rc<State>,
    commands: TypedPipe2<Command>,
) -> Result<()> {
    let mut entries = BTreeMap::<String, Entry>::new();
    let mut retiring = crate::task::Retiring::new();
    let mut closing = None;
    let result = async {
        for subject in state.ledger.snapshot().await?.documents.keys() {
            let (document, _) = storage::read::<Value>(
                state.settings.filesystem,
                &path(subject),
            )
            .await?;
            entries.insert(
                subject.clone(),
                Entry {
                    document: document.unwrap_or_default(),
                    work: None,
                },
            );
        }
        loop {
            retiring.reap().await;
            match commands.rx.next().await? {
                Command::Execute(user, path, method, body, reply) => {
                    let result = crate::workspace::dispatch(
                        &state.settings,
                        &user,
                        &path,
                        &method,
                        &body,
                    )
                    .await;
                    answer(reply, result).await;
                }
                Command::Read(user, token, reply) => {
                    let entry = entries.entry(user.sub.clone()).or_default();
                    answer(reply, entry.document.clone()).await;
                    // 교시: "오직 로컬 컨트롤러 제어만 가능하다."
                    if state.settings.subsystems.relay()
                        && !token.is_empty()
                        && entry.work.is_none()
                        && closing.is_none()
                    {
                        let resident = state.clone();
                        let published = commands.tx.detach();
                        let subject = user.sub.clone();
                        entry.work = Some(spawn_local(async move {
                            let result = collect(&resident, user, &token).await;
                            let _ = published
                                .send(Command::Published(subject, result))
                                .await;
                        }));
                    }
                }
                Command::Published(subject, result) => {
                    let entry = entries.get_mut(&subject).unwrap();
                    if let Some(work) = entry.work.take() {
                        retiring.push(async move {
                            work.busy_join().await;
                            Ok(())
                        });
                    }
                    match result {
                        Ok(document) => entry.document = document,
                        Err(error) => crate::relay::trace(format_args!(
                            "workspace collection: {error}"
                        )),
                    }
                }
                Command::Close(reply) => closing = Some(reply),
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
    let retired = retiring.close().await;
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    result.and(retired).and(read).and(write)
}
