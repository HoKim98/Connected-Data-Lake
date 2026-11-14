//! Resident channel workers, with the same ownership as desktop::Sessions.
//! Explicit start/stop records and channel data live in wasm-direct-fs.

use ::modec::{
    activity::Activity,
    settings::{Edit, Settings},
};
use alloc::{
    collections::BTreeMap,
    format,
    rc::Rc,
    string::{String, ToString},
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
    error::{ErrorKind, bail},
    future::{LocalJoinHandle, spawn_local},
    futures::{
        FutureExt,
        channel::oneshot,
        future::Shared,
        lock::Mutex,
    },
    result::Result,
};
use wasm_direct_fs::Filesystem;

mod service;
mod talk;
pub use service::Bindings;
use service::Service;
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

#[derive(Default)]
pub struct Sessions {
    workers: RefCell<Vec<LocalJoinHandle<()>>>,
    active: Rc<RefCell<BTreeMap<(String, String), Live>>>,
    starting: Mutex<()>,
    publishing: Rc<Mutex<()>>,
    // 교시: "채널에는 응답을 시험할 기능이 존재해야 한다."
    talking: Mutex<()>,
    closed: Cell<bool>,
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

async fn update(
    fs: Filesystem,
    subject: &str,
    publishing: &Mutex<()>,
    change: impl FnOnce(&mut BTreeMap<String, Record>) -> Result<()>,
) -> Result<()> {
    let _publish = publishing.lock().await;
    let path = path(subject);
    let (previous, key) = storage::read(fs, &path).await?;
    let mut rows = previous.unwrap_or_default();
    change(&mut rows)?;
    storage::write(fs, &path, &rows, key.as_deref()).await
}

impl Sessions {
    pub async fn dispatch(
        &self,
        fs: Filesystem,
        subject: &str,
        command: Control,
        settings: &crate::Settings,
    ) -> Result<Value> {
        if subject.is_empty() || self.closed.get() {
            bail!(PermissionDenied, "channel owner is unavailable");
        }
        match command {
            Control::Talk { text, message } => {
                let _talk = self.talking.lock().await;
                talk::run(settings, subject, text, message).await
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
                self.start(fs, subject, bindings, settings).await
            }
            Control::Resume { id } => {
                if !valid_id(&id) {
                    bail!(InvalidInput, "invalid channel identity");
                }
                let record = records(fs, subject)
                    .await?
                    .remove(&id)
                    .ok_or(ErrorKind::NotFound)?;
                let opening = Service::open_managed(
                    settings,
                    fs,
                    subject,
                    record.bindings.clone(),
                );
                self.reopen(fs, subject, record, opening).await
            }
            Control::Stop { id } => self.stop(fs, subject, &id).await,
            Control::Command { id, command } => {
                if !valid_id(&id) {
                    bail!(InvalidInput, "invalid channel identity");
                }
                let live = self
                    .active
                    .borrow()
                    .get(&(subject.into(), id))
                    .cloned()
                    .ok_or(ErrorKind::NotFound)?;
                live.service.control(command).await
            }
            Control::Status => self.status(fs, subject).await,
            Control::Retry { message, reason } => {
                let (request, message) =
                    Activity::retry(fs, subject, &message, &reason).await?;
                let id = ::modec::activity::channel_id(
                    &request.transport,
                    &request.account,
                )?;
                if let Some(live) =
                    self.active.borrow().get(&(subject.into(), id))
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

    async fn start(
        &self,
        fs: Filesystem,
        subject: &str,
        bindings: Bindings,
        settings: &crate::Settings,
    ) -> Result<Value> {
        let opening =
            Service::open_managed(settings, fs, subject, bindings.clone());
        self.start_with(fs, subject, bindings, opening).await
    }

    async fn start_with(
        &self,
        fs: Filesystem,
        subject: &str,
        bindings: Bindings,
        opening: impl core::future::Future<Output = Result<Service>>,
    ) -> Result<Value> {
        let _start = self.starting.lock().await;
        self.opened(fs, subject, bindings, opening).await
    }

    async fn opened(
        &self,
        fs: Filesystem,
        subject: &str,
        bindings: Bindings,
        opening: impl core::future::Future<Output = Result<Service>>,
    ) -> Result<Value> {
        if self.closed.get() {
            bail!(Interrupted, "channel host is closing");
        }
        // Reject invalid process bindings before publishing an enabled service.
        // Use the same validation as the worker that will own these processes.
        bindings.validate()?;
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
        self.register(fs, subject, bindings, service).await
    }

    async fn reopen(
        &self,
        fs: Filesystem,
        subject: &str,
        record: Record,
        opening: impl core::future::Future<Output = Result<Service>>,
    ) -> Result<Value> {
        self.start_with(
            fs,
            subject,
            record.bindings,
            Self::bound(record.identity, opening),
        )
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
            update(fs, subject, &self.publishing, |rows| {
                rows.insert(
                    id.clone(),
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
        let publishing = self.publishing.clone();
        let owner = subject.to_string();
        let mut workers = self.workers.take();
        crate::task::reap(&mut workers).await;
        *self.workers.borrow_mut() = workers;
        let work = spawn_local(async move {
            let error =
                service.serve().await.err().map(|error| error.to_string());
            let saved = update(fs, &owner, &publishing, |rows| {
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

    pub async fn status(&self, fs: Filesystem, subject: &str) -> Result<Value> {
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
    ) -> Result<Value> {
        if !valid_id(id) {
            bail!(InvalidInput, "invalid channel identity");
        }
        let _start = self.starting.lock().await;
        update(fs, subject, &self.publishing, |rows| {
            rows.get_mut(id).ok_or(ErrorKind::NotFound)?.enabled = false;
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

    /// A controller restart restores only services explicitly enabled before
    /// it.
    pub async fn restore(
        &self,
        settings: &crate::Settings,
        owners: &[String],
    ) -> Result<()> {
        let fs = settings.filesystem;
        self.restore_with(fs, owners, |owner, bindings| async move {
            Service::open_managed(settings, fs, &owner, bindings).await
        })
        .await
    }

    async fn restore_with<F, Fut>(
        &self,
        fs: Filesystem,
        owners: &[String],
        mut open: F,
    ) -> Result<()>
    where
        F: FnMut(String, Bindings) -> Fut,
        Fut: core::future::Future<Output = Result<Service>>,
    {
        for owner in owners {
            for (id, _) in records(fs, owner).await? {
                let _start = self.starting.lock().await;
                if self.closed.get() {
                    return Ok(());
                }
                // A stop may have completed while another channel opened.
                // Restore only the currently saved intent under the same gate.
                let Some(record) = records(fs, owner).await?.remove(&id) else {
                    continue;
                };
                if record.enabled {
                    if self
                        .active
                        .borrow()
                        .contains_key(&(owner.clone(), id.clone()))
                    {
                        continue;
                    }
                    let opening = open(owner.clone(), record.bindings.clone());
                    if let Err(error) = self
                        .opened(
                            fs,
                            owner,
                            record.bindings,
                            Self::bound(record.identity, opening),
                        )
                        .await
                    {
                        if self.closed.get() {
                            return Ok(());
                        }
                        update(fs, owner, &self.publishing, |rows| {
                            if let Some(row) = rows.get_mut(&id) {
                                row.error = Some(error.to_string());
                            }
                            Ok(())
                        })
                        .await?;
                    }
                }
            }
        }
        Ok(())
    }

    pub async fn close(&self) {
        self.closed.set(true);
        let _start = self.starting.lock().await;
        for live in self.active.borrow().values() {
            live.service.stop();
        }
        let workers = core::mem::take(&mut *self.workers.borrow_mut());
        for work in workers {
            work.await;
        }
    }
}
