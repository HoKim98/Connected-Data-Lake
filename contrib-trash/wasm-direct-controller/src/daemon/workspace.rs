//! Local workspace replies and remote collection have separate lifetimes.

mod consts;

use super::State;
use crate::task::{LocalJoinHandle, spawn_local};
use alloc::{collections::BTreeMap, format, rc::Rc, string::String, vec::Vec};
use serde_json::{Value, json};
#[cfg(feature = "accounts")]
use wasm_direct_console::control::ControllerInfo;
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
    Credential(String, Option<String>, TypedTx<Option<String>>),
    Execute(User, String, String, Vec<u8>, TypedTx<Result<Value>>),
    Label(User, String, String, TypedTx<Result<Value>>),
    Published(String, Result<Value>),
    #[cfg(feature = "accounts")]
    Catalog(User, String, Result<Vec<ControllerInfo>>),
    #[cfg(feature = "accounts")]
    Collected(
        User,
        String,
        Result<Controller>,
        Option<wasm_direct_tls::Connection>,
    ),
    Close(TypedTx<bool>),
}

// 교시: "해당 작업담당자 task 를 전용으로 만들어 작업을 비동기
// 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
// Workspace documents keep their read-modify-write order in their own task
// while the workspace owner answers credentials and reads at once.
enum Operation {
    Execute(User, String, String, Vec<u8>, TypedTx<Result<Value>>),
    Label(User, Value, String, TypedTx<Result<Value>>),
    #[cfg(feature = "accounts")]
    Collected(User, Value),
    Published(String),
    Close,
}

// 교시: "느긋할 땐 자원을 절약하고 바쁠 땐 DPDK 가 되는"
// One subject's newest document and the label replies its publication
// answers.
struct Publication {
    user: User,
    document: Value,
    replies: Vec<(TypedTx<Result<Value>>, String)>,
}

#[derive(Default)]
struct Entry {
    document: Value,
    credential: Option<String>,
    work: Option<LocalJoinHandle<()>>,
    #[cfg(feature = "accounts")]
    catalog: BTreeMap<String, ControllerInfo>,
    #[cfg(feature = "accounts")]
    controllers: BTreeMap<String, LocalJoinHandle<()>>,
    #[cfg(feature = "accounts")]
    reported: BTreeMap<String, ErrorKind>,
    // 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기
    // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
    // This owner keeps one relay session per controller between its samples.
    #[cfg(feature = "accounts")]
    sessions: BTreeMap<String, wasm_direct_tls::Connection>,
}

impl Entry {
    fn idle(&self) -> bool {
        #[cfg(feature = "accounts")]
        if !self.controllers.is_empty() {
            return false;
        }
        self.work.is_none()
    }

    // 교시: "느긋할 땐 자원을 절약하고 바쁠 땐 DPDK 가 되는"
    // One record per controller and failing kind until it answers.
    #[cfg(feature = "accounts")]
    fn report(&mut self, id: &str, kind: ErrorKind) -> bool {
        let fresh = self.reported.get(id) != Some(&kind);
        if fresh {
            self.reported.insert(id.into(), kind);
        }
        fresh
    }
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

    // 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에
    // 등록된다. 이 정보는 로컬 컨트롤러에 있다."
    // Principal admission precedes this account-owned request. Its actual
    // OIDC bearer stays separate from opaque relay registration tickets.
    pub(super) async fn credential(
        &self,
        subject: &str,
        token: &str,
    ) -> Result<Option<String>> {
        let credential = cfg_select! {
            feature = "accounts" => {
                wasm_direct_console::oidc::account_hint(token)
                    .is_ok_and(|account| account == subject)
                    .then(|| token.into())
            }
            _ => {{
                let _ = token;
                None
            }}
        };
        let stored = self
            .request(|reply| {
                Command::Credential(subject.into(), credential, reply)
            })
            .await?;
        // 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든
        // 제어가 즉각 가능하게 한다."
        // A retained browser bearer serves until its expiry; afterwards the
        // account's relay binding and minted peer tokens carry the request.
        Ok(cfg_select! {
            feature = "accounts" => {{
                let now = builtins::clock::wall_clock_now().await?.as_second();
                stored.filter(|bearer| {
                    wasm_direct_console::oidc::claims(bearer).is_ok_and(
                        |claims| {
                            claims["exp"]
                                .as_i64()
                                .is_some_and(|expiry| expiry > now)
                        },
                    )
                })
            }}
            _ => stored,
        })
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
    pub async fn label(
        &self,
        user: &User,
        id: &str,
        label: &str,
    ) -> Result<Value> {
        self.request(|reply| {
            Command::Label(user.clone(), id.into(), label.into(), reply)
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
        let mut local = state.ledger.document(user).await?;
        // 교시: "인지가능한 모든 리소스를 등록해야 하므로, 클러스터
        // 등록이나 파일시스템 등록, 설정 가져오기, 새로고침 따위를
        // 사용자가 직접 하는 경우가 없어야 한다."
        // A restarted resident publishes its first native catalog before
        // the browser reopens a filesystem queue from that workspace.
        #[cfg(all(target_os = "linux", feature = "inventory"))]
        if local.resources.is_empty()
            && let Some(scanner) = &state.scanner
        {
            let observation = scanner.native().await?;
            let owner = user.clone();
            local = state
                .ledger
                .update(move |ledger| {
                    let document = ledger.document(&owner);
                    observation.apply(document);
                    Ok(document.clone())
                })
                .await?;
        }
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
        // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며, 콘솔은
        // stateless frontend 일 뿐이다."
        controller["telemetry"] = Value::Null;
        #[cfg(feature = "inventory")]
        if state.telemetry.is_some() {
            controller["telemetry"] =
                serde_json::to_value(state.sample().await?)?;
        }
        // 교시: "마운트 시 드라이브 심볼 \"D:\" 등은 내 입장에서 편리하게
        // 사용할 수 있는 형태를 의미한다." Native mounted roots appear
        // beside their original source volume without manual registration.
        #[cfg(all(target_os = "linux", feature = "filesystem"))]
        crate::files::catalog::project(&mut controller["snapshot"]).await?;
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
    let document = collect_console(state, token).await?;
    publish(state, &user, &document).await?;
    Ok(document)
}

async fn publish(state: &State, user: &User, document: &Value) -> Result<()> {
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
    state.settings.filesystem.flush().await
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
async fn collect_controller(
    settings: &crate::Settings,
    kept: &mut Option<wasm_direct_tls::Connection>,
    user: &User,
    token: &str,
    info: ControllerInfo,
) -> Result<Controller> {
    // 교시: "릴레이: 신원증명 및 다른 컨트롤러를 중계.
    // REST API 및 WS 중계. Authorization Bearer token 헤더 필요."
    let address = format!("{}/{}", consts::RELAY, info.machine);
    let value = crate::peer::request_kept(
        settings,
        kept,
        token,
        &format!("{address}{}", consts::LOCAL_PATH),
        "GET",
        &[],
    )
    .await?;
    let local: Document = serde_json::from_value(value)?;
    if local.owner != user.sub {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let native = crate::peer::request_kept(
        settings,
        kept,
        token,
        &format!("{address}{}", consts::INFO_PATH),
        "GET",
        &[],
    )
    .await?;
    // 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라."
    if native["controllerId"].as_str() != Some(info.id.as_str()) {
        return Err(ErrorKind::InvalidData.into());
    }
    // 교시: "각 서브시스템은 반드시 cfg feature 로 gated 되어야 한다."
    let telemetry = if native["capabilities"].as_array().is_some_and(|items| {
        items
            .iter()
            .any(|item| item.as_str() == Some(consts::TELEMETRY_CAPABILITY))
    }) {
        Some(serde_json::from_value(
            crate::peer::request_kept(
                settings,
                kept,
                token,
                &format!("{address}{}", consts::TELEMETRY_PATH),
                "GET",
                &[],
            )
            .await?,
        )?)
    } else {
        None
    };
    let now = builtins::clock::wall_clock_now().await?.as_second();
    Ok(Controller {
        info,
        last_seen: now,
        snapshot: Snapshot::from_document(&local, now),
        telemetry,
        ..Controller::default()
    })
}

// 교시: "해당 작업담당자 task 를 전용으로 만들어 작업을 비동기
// 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
#[cfg(feature = "accounts")]
fn submit_controller(
    entry: &mut Entry,
    state: &Rc<State>,
    user: &User,
    token: &str,
    info: ControllerInfo,
    commands: &TypedTx<Command>,
) {
    if info.id == state.identity.id || entry.controllers.contains_key(&info.id)
    {
        return;
    }
    let id = info.id.clone();
    let key = id.clone();
    let settings = state.settings.clone();
    let user = user.clone();
    let token = token.to_string();
    let completed = commands.detach();
    // 교시: "느긋할 땐 자원을 절약하고 바쁠 땐 DPDK 가 되는"
    // The sample carries this controller's kept relay session and hands it
    // back with its answer, so a sample costs its requests, not a handshake.
    let mut kept = entry.sessions.remove(&info.id);
    let work = spawn_local(async move {
        let result =
            collect_controller(&settings, &mut kept, &user, &token, info).await;
        let _ = completed
            .send(Command::Collected(user, id, result, kept))
            .await;
    });
    entry.controllers.insert(key, work);
}

// 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
fn submit(
    entry: &mut Entry,
    state: &Rc<State>,
    user: &User,
    token: &str,
    commands: &TypedTx<Command>,
) {
    #[cfg(feature = "accounts")]
    if state.settings.subsystems.accounts() {
        for info in entry.catalog.values().cloned().collect::<Vec<_>>() {
            submit_controller(entry, state, user, token, info, commands);
        }
        if entry.work.is_none() {
            let settings = state.settings.clone();
            let user = user.clone();
            let token = token.to_string();
            let completed = commands.detach();
            entry.work = Some(spawn_local(async move {
                let result = crate::peer::controllers(&settings, &token).await;
                let _ =
                    completed.send(Command::Catalog(user, token, result)).await;
            }));
        }
        return;
    }
    if entry.work.is_none() {
        let state = state.clone();
        let user = user.clone();
        let token = token.to_string();
        let completed = commands.detach();
        entry.work = Some(spawn_local(async move {
            let subject = user.sub.clone();
            let result = collect(&state, user, &token).await;
            let _ = completed.send(Command::Published(subject, result)).await;
        }));
    }
}

#[cfg(feature = "accounts")]
async fn collection_error(
    state: &State,
    id: &str,
    error: wasm_direct_core::error::Error,
) {
    if let Some(diagnostics) = &state.settings.diagnostics {
        let _ = diagnostics
            .write(
                crate::platform::DiagnosticLevel::Error,
                format_args!("{} {id}: {error}", consts::COLLECTION_FAILURE),
            )
            .await;
    }
}

// 교시: "느긋할 땐 자원을 절약하고 바쁠 땐 DPDK 가 되는"
// Each subject keeps one publication in flight; a newer document takes the
// place of the queued one, so collection never outpaces durable writes.
fn queue(
    publishing: &mut BTreeMap<String, Option<Publication>>,
    retiring: &mut crate::task::Retiring,
    state: &Rc<State>,
    completed: &TypedTx<Operation>,
    publication: Publication,
) {
    match publishing.get_mut(&publication.user.sub) {
        Some(Some(next)) => {
            next.document = publication.document;
            next.replies.extend(publication.replies);
        }
        Some(next) => *next = Some(publication),
        None => start(publishing, retiring, state, completed, publication),
    }
}

// 교시: "해당 작업담당자 task 를 전용으로 만들어 작업을 비동기
// 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
// The publication task answers its label replies and returns its subject
// through the documents SQ.
fn start(
    publishing: &mut BTreeMap<String, Option<Publication>>,
    retiring: &mut crate::task::Retiring,
    state: &Rc<State>,
    completed: &TypedTx<Operation>,
    publication: Publication,
) {
    publishing.insert(publication.user.sub.clone(), None);
    let state = state.clone();
    let completed = completed.detach();
    retiring.push(async move {
        let Publication {
            user,
            document,
            replies,
        } = publication;
        let result = publish(&state, &user, &document).await;
        for (reply, label) in replies {
            let answer = match &result {
                Ok(()) => Ok(json!({"label":label})),
                Err(error) => Err((*error.kind()).into()),
            };
            let _ = reply.send(answer).await;
            let _ = reply.close().await;
        }
        #[cfg(feature = "accounts")]
        if let Err(error) = result {
            collection_error(&state, &user.sub, error).await;
        }
        completed.send(Operation::Published(user.sub)).await
    });
}

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데,
// 작업이 없으면 스케줄러가 CPU를 할당하지 않고"
// Each document operation completes before the next one reads its rows.
async fn documents(
    state: Rc<State>,
    operations: TypedPipe2<Operation>,
) -> Result<()> {
    let mut retiring = crate::task::Retiring::new();
    let mut publishing = BTreeMap::<String, Option<Publication>>::new();
    let mut closing = false;
    let result = async {
        loop {
            retiring.reap().await;
            if closing && publishing.is_empty() {
                return Ok(());
            }
            match operations.rx.next().await? {
                Operation::Execute(user, path, method, body, reply) => {
                    let result = crate::workspace::dispatch(
                        &state.settings,
                        &user,
                        &path,
                        &method,
                        &body,
                    )
                    .await;
                    retiring.complete(reply, result);
                }
                // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며,
                // 콘솔은 stateless frontend 일 뿐이다."
                Operation::Label(user, document, label, reply) => queue(
                    &mut publishing,
                    &mut retiring,
                    &state,
                    &operations.tx,
                    Publication {
                        user,
                        document,
                        replies: Vec::from([(reply, label)]),
                    },
                ),
                #[cfg(feature = "accounts")]
                Operation::Collected(user, document) => queue(
                    &mut publishing,
                    &mut retiring,
                    &state,
                    &operations.tx,
                    Publication {
                        user,
                        document,
                        replies: Vec::new(),
                    },
                ),
                Operation::Published(subject) => {
                    if let Some(Some(next)) = publishing.remove(&subject) {
                        start(
                            &mut publishing,
                            &mut retiring,
                            &state,
                            &operations.tx,
                            next,
                        );
                    }
                }
                Operation::Close => closing = true,
            }
        }
    }
    .await;
    ended(&state, consts::DOCUMENTS_END, &result).await;
    let read = operations.rx.close().await;
    let retired = retiring.close().await;
    let write = operations.tx.close().await;
    result.and(retired).and(read).and(write)
}

// 교시: "오류 등 중요 진단 정보만 포함해야 한다."
// An owner whose queue ends before its close names the cause in the log at
// once; its closed queue then answers every caller with that end.
async fn ended(state: &State, owner: &str, result: &Result<()>) {
    if let Err(error) = result
        && let Some(diagnostics) = &state.settings.diagnostics
    {
        let _ = diagnostics
            .write(
                crate::platform::DiagnosticLevel::Error,
                format_args!("{owner}: {error}"),
            )
            .await;
    }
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
    let owner = state.clone();
    let (documents, documents_work) =
        crate::task::owner(consts::DOCUMENTS, move |operations| {
            self::documents(owner, operations)
        })
        .await?;
    let result = async {
        for subject in state.ledger.snapshot().await?.documents.keys() {
            let (document, _) = storage::read::<Value>(
                state.settings.filesystem,
                &path(subject),
            )
            .await?;
            let document = document.unwrap_or_default();
            #[cfg(feature = "accounts")]
            let mut catalog = BTreeMap::new();
            // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며, 콘솔은
            // stateless frontend 일 뿐이다."
            // A held label alone names this controller; collected
            // controllers carry their info into the catalog.
            #[cfg(feature = "accounts")]
            for info in document["controllers"]
                .as_object()
                .into_iter()
                .flat_map(|items| items.values())
                .filter_map(|controller| controller.get("info"))
            {
                let info: ControllerInfo =
                    serde_json::from_value(info.clone())?;
                catalog.insert(info.id.clone(), info);
            }
            entries.insert(
                subject.clone(),
                Entry {
                    document,
                    #[cfg(feature = "accounts")]
                    catalog,
                    ..Entry::default()
                },
            );
        }
        loop {
            retiring.reap().await;
            match commands.rx.next().await? {
                Command::Execute(user, path, method, body, reply) => {
                    documents
                        .send(Operation::Execute(
                            user, path, method, body, reply,
                        ))
                        .await?;
                }
                // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며,
                // 콘솔은 stateless frontend 일 뿐이다."
                Command::Label(user, id, label, reply) => {
                    let entry = entries.entry(user.sub.clone()).or_default();
                    if entry.document.is_null() {
                        entry.document = serde_json::to_value(Document {
                            owner: user.sub.clone(),
                            ..Document::default()
                        })?;
                    }
                    entry.document["controllers"][&id]["label"] =
                        label.clone().into();
                    let document = entry.document.clone();
                    documents
                        .send(Operation::Label(user, document, label, reply))
                        .await?;
                }
                Command::Read(user, token, reply) => {
                    let entry = entries.entry(user.sub.clone()).or_default();
                    // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이
                    // 아니라 wasm-direct-core task spawn + pipe2 로
                    // io_uring 이나 NVMe 와 같이 해당 작업담당자 task 를
                    // 전용으로 만들어 작업을 비동기 제출+대기하는 식으로
                    // 작업 큐를 구성해 처리해야 한다."
                    // The account owner receives the next request while
                    // this reply's task settles its send and close CQ.
                    retiring.complete(reply, entry.document.clone());
                    // 교시: "오직 로컬 컨트롤러 제어만 가능하다."
                    if state.settings.subsystems.relay()
                        && !token.is_empty()
                        && closing.is_none()
                    {
                        submit(entry, &state, &user, &token, &commands.tx);
                    }
                }
                Command::Credential(subject, credential, reply) => {
                    let entry = entries.entry(subject).or_default();
                    if credential.is_some() {
                        entry.credential = credential;
                    }
                    retiring.complete(reply, entry.credential.clone());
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
                #[cfg(feature = "accounts")]
                Command::Catalog(user, token, result) => {
                    let entry = entries.get_mut(&user.sub).unwrap();
                    if let Some(work) = entry.work.take() {
                        retiring.push(async move {
                            work.busy_join().await;
                            Ok(())
                        });
                    }
                    match result {
                        Ok(controllers) => {
                            entry.reported.remove(&user.sub);
                            for info in controllers {
                                entry
                                    .catalog
                                    .insert(info.id.clone(), info.clone());
                                if closing.is_none() {
                                    submit_controller(
                                        entry,
                                        &state,
                                        &user,
                                        &token,
                                        info,
                                        &commands.tx,
                                    );
                                }
                            }
                        }
                        Err(error)
                            if entry.report(&user.sub, *error.kind()) =>
                        {
                            let state = state.clone();
                            let subject = user.sub.clone();
                            retiring.push(async move {
                                collection_error(&state, &subject, error).await;
                                Ok(())
                            });
                        }
                        Err(_) => {}
                    }
                }
                #[cfg(feature = "accounts")]
                Command::Collected(user, id, result, kept) => {
                    let entry = entries.get_mut(&user.sub).unwrap();
                    if let Some(work) = entry.controllers.remove(&id) {
                        retiring.push(async move {
                            work.busy_join().await;
                            Ok(())
                        });
                    }
                    if let Some(kept) = kept {
                        entry.sessions.insert(id.clone(), kept);
                    }
                    // 교시: "인지가능한 모든 리소스를 등록해야 하므로,
                    // 클러스터 등록이나 파일시스템 등록, 설정 가져오기,
                    // 새로고침 따위를 사용자가 직접 하는 경우가 없어야 한다."
                    // Each completed HTTP sample advances only its own
                    // controller; discovery and other peers keep their tasks.
                    match result {
                        Ok(mut controller) => {
                            entry.reported.remove(&id);
                            if entry.document.is_null() {
                                entry.document =
                                    serde_json::to_value(Document {
                                        owner: user.sub.clone(),
                                        ..Document::default()
                                    })?;
                            }
                            // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가
                            // 맡으며, 콘솔은 stateless frontend 일 뿐이다."
                            if let Some(label) = entry.document["controllers"]
                                [&id]["label"]
                                .as_str()
                            {
                                controller.label = label.into();
                            }
                            entry.document["controllers"][&id] =
                                serde_json::to_value(controller)?;
                        }
                        Err(error) => {
                            // 교시: "하나의 계정이 그 자체로 하나의 클러스터가
                            // 되는 것이다." A sample that passes its deadline
                            // or loses its connection keeps the controller's
                            // last row; the next round samples that controller
                            // again.
                            if !matches!(
                                error.kind(),
                                ErrorKind::TimedOut
                                    | ErrorKind::UnexpectedEof
                                    | ErrorKind::ConnectionAborted
                                    | ErrorKind::ConnectionReset
                                    | ErrorKind::BrokenPipe
                            ) {
                                entry.catalog.remove(&id);
                                if let Some(kept) = entry.sessions.remove(&id) {
                                    retiring.push(
                                        async move { kept.close().await },
                                    );
                                }
                                if let Some(controllers) =
                                    entry.document["controllers"]
                                        .as_object_mut()
                                {
                                    controllers.remove(&id);
                                }
                            }
                            if entry.report(&id, *error.kind()) {
                                let state = state.clone();
                                retiring.push(async move {
                                    collection_error(&state, &id, error).await;
                                    Ok(())
                                });
                            }
                        }
                    }
                    let document = entry.document.clone();
                    documents
                        .send(Operation::Collected(user, document))
                        .await?;
                }
                Command::Close(reply) => closing = Some(reply),
            }
            if closing.is_some() && entries.values().all(Entry::idle) {
                retiring.complete(closing.take().unwrap(), true);
                return Ok(());
            }
        }
    }
    .await;
    ended(&state, consts::OWNER_END, &result).await;
    let read = commands.rx.close().await;
    let documents_closed = documents.send(Operation::Close).await;
    let documents_joined = documents_work.busy_join().await;
    let retired = retiring.close().await;
    let write = commands.tx.close().await;
    result
        .and(documents_closed)
        .and(documents_joined)
        .and(retired)
        .and(read)
        .and(write)
}
