//! One task owns drive allocation, native mounts and their durable records.
mod consts;

use super::{State, filesystem_connections};
use crate::{
    mount,
    platform::native_path,
    relay,
    task::{LocalJoinHandle, spawn_local},
};
use alloc::{
    boxed::Box,
    collections::BTreeMap,
    format,
    rc::Rc,
    string::{String, ToString},
    vec::Vec,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use wasm_direct_console::{
    Resource, ResourceKind, User, model::Mount, storage,
};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::RawFd,
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

pub(super) struct Mounts {
    commands: TypedTx<Command, RawFd>,
}

pub(super) enum Command {
    Mount(User, Option<String>, mount::Request, TypedTx<Result<Value>>),
    Opened(Box<Opening>, Result<Value>, TypedTx<Result<Value>>),
    Unmount(User, String, TypedTx<Result<Value>>),
    Observe(TypedTx<Result<()>>),
    Empty(TypedTx<bool>),
    Detach(TypedTx<Vec<Detached>>),
    Adopt(Vec<Detached>, TypedTx<Result<()>>),
    Close(TypedTx<Result<()>>),
}

// 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로 컨트롤러를
// 무중단 배포하라."
// Everything the successor resident adopts from the resident it succeeds.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Adoption {
    pub(super) sessions: Vec<crate::filesystem::Adopted>,
    pub(super) mounts: Vec<Detached>,
    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    // The tunnel peers the successor connects again with the same key.
    #[cfg(feature = "vpn")]
    pub(super) vpn: Vec<String>,
    // The tunnel the successor takes: the Linux kernel device with its peer
    // sessions, or the Windows adapter or macOS utun port and peers.
    #[cfg(all(
        any(target_os = "linux", target_os = "macos", windows),
        feature = "vpn"
    ))]
    pub(super) tunnel: Option<crate::vpn::Handoff>,
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
// A mounted volume whose driver keeps running for the successor resident.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Detached {
    owner: String,
    record: Mount,
    control: String,
}

// 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고, 여러 작업이 동시에
// 닥쳐 바쁠 땐 스케줄러가 자동으로 busy-poll 을 하므로"
// A mount whose session round trip runs in its own task while this owner
// serves the next command; drive allocation stays with the owner.
pub(super) struct Opening {
    user: User,
    token: Option<String>,
    request: mount::Request,
    resource: Resource,
}

enum Mounting {
    Present(Value),
    Opening(Box<Opening>),
}

struct Owner {
    state: Rc<State>,
    mounts: BTreeMap<(String, String), mount::Live>,
}

impl Mounts {
    // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
    // wasm-direct-core task spawn + pipe2 로"
    pub(super) async fn open() -> Result<(Self, crate::task::Start<Rc<State>>)>
    {
        let (commands, work) =
            crate::task::deferred(consts::REQUESTS, |state, commands| {
                run(state, BTreeMap::new(), commands)
            })
            .await?;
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

    pub(super) async fn mount(
        &self,
        user: &User,
        token: Option<&str>,
        request: mount::Request,
    ) -> Result<Value> {
        self.request(|reply| {
            Command::Mount(
                user.clone(),
                token.map(ToString::to_string),
                request,
                reply,
            )
        })
        .await?
    }

    pub(super) async fn unmount(&self, user: &User, id: &str) -> Result<Value> {
        self.request(|reply| {
            Command::Unmount(user.clone(), id.to_string(), reply)
        })
        .await?
    }

    pub(super) async fn observe(&self) -> Result<()> {
        self.request(Command::Observe).await?
    }

    pub(super) async fn is_empty(&self) -> Result<bool> {
        self.request(Command::Empty).await
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
    // 끊기지 않게 하는 것을 포함한다."
    pub(super) async fn detach(&self) -> Result<Vec<Detached>> {
        self.request(Command::Detach).await
    }

    pub(super) async fn adopt(&self, detached: Vec<Detached>) -> Result<()> {
        self.request(|reply| Command::Adopt(detached, reply))
            .await?
    }

    pub(super) async fn close(&self) -> Result<()> {
        self.request(Command::Close).await?
    }
}

async fn complete<T: Send + Unpin>(reply: TypedTx<T>, answer: T) {
    let _ = reply.send(answer).await;
    let _ = reply.close().await;
}

pub(super) async fn run(
    state: Rc<State>,
    mounts: BTreeMap<(String, String), mount::Live>,
    commands: TypedPipe2<Command>,
) -> Result<()> {
    let mut owner = Owner { state, mounts };
    let mut completions = Vec::<LocalJoinHandle<()>>::new();
    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로"
    let result = async {
        loop {
            crate::task::reap(&mut completions).await;
            match commands.rx.next().await? {
                Command::Mount(user, token, request, reply) => {
                    match owner.mount(user, token, request).await {
                        Ok(Mounting::Present(record)) => {
                            complete(reply, Ok(record)).await;
                        }
                        Ok(Mounting::Opening(opening)) => {
                            let state = owner.state.clone();
                            let opened = commands.tx.detach();
                            completions.push(spawn_local(async move {
                                let session = opening.session(&state).await;
                                let _ = opened
                                    .send(Command::Opened(
                                        opening, session, reply,
                                    ))
                                    .await;
                            }));
                        }
                        Err(error) => complete(reply, Err(error)).await,
                    }
                }
                Command::Opened(opening, session, reply) => {
                    let answer = match session {
                        Ok(session) => owner.mounted(*opening, session).await,
                        Err(error) => Err(error),
                    };
                    complete(reply, answer).await;
                }
                Command::Unmount(user, id, reply) => {
                    let answer = owner.unmount(&user, &id).await;
                    complete(reply, answer).await;
                }
                Command::Observe(reply) => {
                    let answer = owner.observe().await;
                    complete(reply, answer).await;
                }
                Command::Empty(reply) => {
                    complete(reply, owner.mounts.is_empty()).await;
                }
                // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체
                // 연결이 끊기지 않게 하는 것을 포함한다."
                // Detached drivers keep their volumes; this owner leaves
                // with the resident.
                Command::Detach(reply) => {
                    let detached = core::mem::take(&mut owner.mounts)
                        .into_iter()
                        .map(|((owner, _), live)| Detached {
                            owner,
                            record: live.record,
                            control: live.control,
                        })
                        .collect();
                    complete(reply, detached).await;
                    return Ok(());
                }
                Command::Adopt(detached, reply) => {
                    let answer = owner.adopt(detached).await;
                    complete(reply, answer).await;
                }
                Command::Close(reply) => {
                    for work in completions.drain(..) {
                        work.busy_join().await;
                    }
                    let answer = owner.close().await;
                    complete(reply, answer).await;
                    return Ok(());
                }
            }
        }
    }
    .await;
    for work in completions {
        work.busy_join().await;
    }
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    result.and(read).and(write)
}

impl Opening {
    // 교시: "모든 마운트 버튼은 현재 로컬 컨트롤러에 대한 마운트여야 한다."
    async fn session(&self, state: &State) -> Result<Value> {
        let updated = state.configured(self.token.as_deref(), false).await?;
        let source = self.resource.details["sourceController"]
            .as_str()
            .unwrap_or(&state.identity.id);
        if source == state.identity.id {
            state
                .files()?
                .mount(
                    &updated,
                    state.ledger.document(&self.user).await?,
                    &self.user,
                    &self.request.resource,
                    &self.request.path,
                    self.request.read_only,
                    true,
                )
                .await
        } else {
            state
                .peer_filesystem(
                    &self.user,
                    self.token.as_deref(),
                    source,
                    &self.request.resource,
                    &self.request.path,
                    self.request.read_only,
                )
                .await
        }
    }
}

impl Owner {
    // 교시: "모든 마운트 버튼은 현재 로컬 컨트롤러에 대한 마운트여야 한다."
    async fn mount(
        &mut self,
        user: User,
        token: Option<String>,
        mut request: mount::Request,
    ) -> Result<Mounting> {
        let state = &self.state;
        state.files()?;
        let resource = if let Some(resource) = &request.source {
            resource.clone()
        } else {
            state
                .ledger
                .document(&user)
                .await?
                .resources
                .get(&request.resource)
                .cloned()
                .ok_or(ErrorKind::NotFound)?
        };
        request.read_only |= resource.details["ro"].as_bool() == Some(true)
            || resource.details["IsReadOnly"].as_bool() == Some(true);
        // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
        let target = if request.target.is_empty() {
            match self.target(&resource, &request.path) {
                Some(target) => target,
                None => mount::destination(&resource, &request.path).await?,
            }
        } else {
            request.target.clone()
        };
        if let Some(record) = self.present(&target).await? {
            return Ok(Mounting::Present(record));
        }
        Ok(Mounting::Opening(Box::new(Opening {
            user,
            token,
            request,
            resource,
        })))
    }

    // 교시: "Windows 에서는 D: 와 같이 드라이브로, Linux 에서는 gvfs 를
    // 우선 사용하되"
    // A resource path that already holds a mount answers that mount's
    // target, so a repeated Mount keeps its drive letter or directory.
    fn target(&self, resource: &Resource, path: &str) -> Option<String> {
        self.mounts
            .values()
            .find(|live| {
                live.record.resource == resource.id && live.record.path == path
            })
            .map(|live| live.record.target.clone())
    }

    // 교시: "모든 기능, 분기, 예외 처리는 항상 '작동이 되어야 하는
    // 상황'을 원칙으로 하며"
    // A running mount of the target answers its record; a target whose
    // driver stopped takes the new driver in its place.
    async fn present(&mut self, target: &str) -> Result<Option<Value>> {
        let state = &self.state;
        let present = self
            .mounts
            .iter()
            .find(|(_, live)| live.record.target == target)
            .map(|(key, live)| (key.clone(), live.process));
        if let Some((key, process)) = present {
            let running = match process {
                Some(process) => {
                    state.settings.processes.status(process).await?
                        == consts::RUNNING
                }
                None => mount::serving(target).await?,
            };
            if let Some(live) = self.mounts.get_mut(&key) {
                if running && live.record.error.is_none() {
                    return Ok(Some(serde_json::to_value(&live.record)?));
                }
                mount::stop(&state.settings, live, &ResourceKind::WasmDirectFs)
                    .await?;
            }
            self.mounts.remove(&key);
        }
        Ok(None)
    }

    // 교시: "모든 마운트 버튼은 현재 로컬 컨트롤러에 대한 마운트여야 한다."
    // The owner allocates the target and starts the native mount once the
    // session of the opening arrives.
    async fn mounted(
        &mut self,
        opening: Opening,
        session: Value,
    ) -> Result<Value> {
        let Opening {
            user,
            token,
            mut request,
            resource,
        } = opening;
        if request.target.is_empty() {
            request.target = match self.target(&resource, &request.path) {
                Some(target) => target,
                None => mount::destination(&resource, &request.path).await?,
            };
        }
        if let Some(record) = self.present(&request.target).await? {
            return Ok(record);
        }
        let state = &self.state;
        let updated = state.configured(token.as_deref(), false).await?;
        let connections = filesystem_connections(&session)?;
        request.connections =
            serde_json::from_value(serde_json::to_value(&connections)?)?;
        let row = format!(
            "mounts/{}/connections",
            session["session"].as_str().ok_or(ErrorKind::InvalidData)?
        );
        storage::write(updated.filesystem, &row, &connections, None).await?;
        // 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그
        // 파일밖에 없어야 한다."
        // The connection file lives in its own session directory, and that
        // directory leaves with the file once the driver has started.
        cfg_select! {
            windows => {
                let directory = mount::directory(
                    &updated,
                    session["session"]
                        .as_str()
                        .ok_or(ErrorKind::InvalidData)?,
                )?;
            }
            _ => {
                let directory = native_path(&updated.state)?.join(&format!(
                    "runtime/mounts/{}",
                    session["session"]
                        .as_str()
                        .ok_or(ErrorKind::InvalidData)?
                ));
            }
        }
        let native = directory.join(consts::CONNECTIONS_FILE);
        updated.filesystem.export(&row, &native).await?;
        let result = mount::start(&updated, &resource, &request, &native).await;
        let _ = builtins::fs::unlink(&native).await;
        let _ = crate::files::remove_tree(directory).await;
        let _ = updated.filesystem.delete(&row).await;
        let live = result?;
        let record = live.record.clone();
        self.mounts
            .insert((user.sub.clone(), record.id.clone()), live);
        let owner = user.clone();
        let result = state
            .ledger
            .update(move |ledger| {
                let document = ledger.document(&owner);
                if request.source.is_some() {
                    let mut resource = resource;
                    if let Some(details) = resource.details.as_object_mut() {
                        details.remove("mountPoint");
                        details.remove("root");
                    }
                    document.resources.insert(resource.id.clone(), resource);
                }
                document.mounts.insert(record.id.clone(), record.clone());
                document.revision = document.revision.saturating_add(1);
                Ok(serde_json::to_value(record)?)
            })
            .await?;
        state.wake.notify().await?;
        Ok(result)
    }

    // 교시: "마운트 해제 등 관리는 모두 이 대시보드에서 할 수 있어야 한다."
    async fn unmount(&mut self, user: &User, id: &str) -> Result<Value> {
        // The selected mount owns its pending writes. A browser request can
        // be waiting on this volume, so draining every browser operation here
        // would prevent that same volume from receiving its stop request.
        let key = (user.sub.clone(), id.to_string());
        // 교시: "모든 wasm-direct-fs 는 콘솔에서든 탐색기에서든
        // 명령어로든 언마운트가능한 상태로 하라."
        #[cfg(windows)]
        if !self.mounts.contains_key(&key) {
            let document = self.state.ledger.document(user).await?;
            let resource =
                document.resources.get(id).ok_or(ErrorKind::NotFound)?;
            if resource.details["filesystem"].as_str() != Some("wasm-direct-fs")
            {
                return Err(ErrorKind::InvalidInput.into());
            }
            let target = resource.details["mountPoint"]
                .as_str()
                .ok_or(ErrorKind::NotFound)?;
            mount::stop_volume(&self.state.settings, target).await?;
            #[cfg(feature = "inventory")]
            self.state.discover(user).await?;
            self.state.wake.notify().await?;
            return Ok(
                serde_json::json!({"target":target,"state":"unmounted"}),
            );
        }
        let live = self.mounts.get_mut(&key).ok_or(ErrorKind::NotFound)?;
        mount::stop(&self.state.settings, live, &ResourceKind::WasmDirectFs)
            .await?;
        let record = live.record.clone();
        self.mounts.remove(&key);
        let owner = user.clone();
        let result = self
            .state
            .ledger
            .update(move |ledger| {
                let document = ledger.document(&owner);
                document.mounts.insert(record.id.clone(), record.clone());
                document.revision = document.revision.saturating_add(1);
                Ok(serde_json::to_value(record)?)
            })
            .await?;
        self.state.wake.notify().await?;
        Ok(result)
    }

    // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
    async fn observe(&mut self) -> Result<()> {
        let mut removed = Vec::new();
        let mut changed = Vec::new();
        for (key, live) in &mut self.mounts {
            let mounted =
                match mount::mounted(&self.state.settings, &live.record.target)
                    .await
                {
                    Ok(mounted) => mounted,
                    Err(error) => {
                        relay::trace(format_args!(
                            "mount observation: {error}"
                        ));
                        continue;
                    }
                };
            if !mounted {
                live.record.state = consts::UNMOUNTED.to_string();
                if let Some(process) = live.process {
                    if self.state.settings.processes.status(process).await?
                        == consts::RUNNING
                    {
                        continue;
                    }
                    // 교시: "탐색기에서 꺼내기 작동 되지도 않네?"
                    // 교시: "모든 wasm-direct-fs 는 콘솔에서든 탐색기에서든
                    // 명령어로든 언마운트가능한 상태로 하라."
                    mount::release(&self.state.settings, live, process).await?;
                } else if !mount::released(&self.state.settings, live).await? {
                    continue;
                }
                changed.push((key.clone(), live.record.clone()));
                removed.push(key.clone());
            } else if live.record.error.is_none()
                && match live.process {
                    Some(process) => {
                        self.state.settings.processes.status(process).await?
                            != consts::RUNNING
                    }
                    None => !mount::serving(&live.record.target).await?,
                }
            {
                live.record.error = Some(consts::DRIVER_STOPPED.to_string());
                changed.push((key.clone(), live.record.clone()));
            }
        }
        for key in removed {
            self.mounts.remove(&key);
        }
        if !changed.is_empty() {
            self.state
                .ledger
                .update(move |ledger| {
                    for ((owner, id), record) in changed {
                        if let Some(document) = ledger.documents.get_mut(&owner)
                        {
                            document.mounts.insert(id, record);
                            document.revision =
                                document.revision.saturating_add(1);
                        }
                    }
                    Ok(())
                })
                .await?;
            // 교시: "사용자가 수동으로 새로고침 버튼을 누르는 오만한 UX
            // 가 없어야 한다."
            self.state.wake.notify().await?;
        }
        Ok(())
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
    // 끊기지 않게 하는 것을 포함한다."
    // The successor owns each running driver's volume through its record
    // and stop file, exactly as the resident that started the driver.
    async fn adopt(&mut self, detached: Vec<Detached>) -> Result<()> {
        let mut records = Vec::new();
        for Detached {
            owner,
            record,
            control,
        } in detached
        {
            records.push((owner.clone(), record.clone()));
            self.mounts.insert(
                (owner, record.id.clone()),
                mount::Live {
                    record,
                    process: None,
                    control,
                },
            );
        }
        self.state
            .ledger
            .update(move |ledger| {
                for (owner, record) in records {
                    if let Some(document) = ledger.documents.get_mut(&owner) {
                        document.mounts.insert(record.id.clone(), record);
                        document.revision = document.revision.saturating_add(1);
                    }
                }
                Ok(())
            })
            .await?;
        self.state.wake.notify().await
    }

    // 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만
    // 허용하고, 예외는 없다."
    async fn close(&mut self) -> Result<()> {
        // 교시: "파일 마운트, VPN 등 일체는 컨트롤러 종료 시 자동으로
        // 제거되도록 하라."
        let mounts = core::mem::take(&mut self.mounts);
        let mut result = Ok(());
        for ((owner, _), mut live) in mounts {
            let stopped = mount::stop(
                &self.state.settings,
                &mut live,
                &ResourceKind::WasmDirectFs,
            )
            .await;
            if let Err(error) = &stopped {
                live.record.error = Some(error.to_string());
            }
            result = result.and(stopped);
            self.state
                .ledger
                .update(move |ledger| {
                    if let Some(document) = ledger.documents.get_mut(&owner) {
                        document
                            .mounts
                            .insert(live.record.id.clone(), live.record);
                        document.revision = document.revision.saturating_add(1);
                    }
                    Ok(())
                })
                .await?;
        }
        result
    }
}
