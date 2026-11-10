//! Resident mail responses through the existing Router and process Manager.

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::{cell::Cell, pin::pin, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::json;
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, error},
    futures::future::{Either, join, select},
};
use wasm_direct_fs::Filesystem;

use crate::{
    Outcome, Request,
    channel::{Channel, Identity, Outgoing},
    config::Config,
    journal::QueueStatus,
    model::Transport,
    policy::Policy,
    process::{Client, Manager},
    settings::Settings,
    storage,
};

use super::{Binding, Dispatch, Email, Inbox, authentication};

#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Bindings {
    pub email: Binding,
    pub authentication_service: String,
    pub credential: String,
    pub directory: String,
    pub scratch: String,
    pub concurrency: usize,
    pub poll_ms: u64,
}

#[derive(Clone, Serialize)]
pub struct Status {
    pub identity: Identity,
    pub running: bool,
    pub connected: bool,
}

pub struct Service {
    subject: String,
    channel: Email,
    bindings: Bindings,
    running: Cell<bool>,
}

impl Service {
    async fn credential(
        fs: Filesystem,
        subject: &str,
        binding: &Bindings,
    ) -> wasm_direct_core::result::Result<String> {
        let prefix = format!("{}/credentials/", storage::owner_root(subject)?);
        let path = &binding.credential;
        if !path.starts_with(&prefix)
            || path[prefix.len()..].is_empty()
            || path[prefix.len()..]
                .split('/')
                .any(|part| matches!(part, "" | "." | ".."))
            || path.contains('\\')
            || path.chars().any(char::is_control)
        {
            return Err(ErrorKind::PermissionDenied.into());
        }
        if binding.authentication_service.is_empty()
            || binding.authentication_service.chars().any(|c| {
                c.is_control()
                    || c.is_whitespace()
                    || matches!(c, ';' | '=' | '(' | ')' | '"' | '\\')
            })
        {
            return Err(ErrorKind::InvalidInput.into());
        }
        Ok(String::from_utf8(fs.read_range(path, 0, 2049).await?)?)
    }

    pub async fn open(
        fs: Filesystem,
        subject: &str,
        bindings: Bindings,
    ) -> wasm_direct_core::result::Result<Self> {
        let credential = Self::credential(fs, subject, &bindings).await?;
        let channel =
            Email::open(fs, subject, bindings.email.clone(), credential)
                .await?;
        Self::open_at(subject, channel, bindings).await
    }

    async fn open_at(
        subject: &str,
        channel: Email,
        bindings: Bindings,
    ) -> wasm_direct_core::result::Result<Self> {
        let this = Self {
            subject: subject.into(),
            channel,
            bindings,
            running: Cell::new(false),
        };
        let config = this
            .configuration()
            .await
            .map_err(|cause| error!(Other, "{cause}"))?;
        Policy::compile(&config)
            .await
            .map_err(|cause| error!(Other, "{cause}"))?;
        Ok(this)
    }

    async fn configuration(&self) -> Result<Config> {
        let config = Settings::read(self.channel.fs, &self.subject)
            .await?
            .config
            .context("Response configuration absent")?;
        ensure!(
            config
                .contact("email", &self.channel.identity.account)
                .is_some(),
            "Authenticated mail account is absent from contacts"
        );
        Ok(config)
    }

    pub fn status(&self) -> Status {
        Status {
            identity: self.channel.identity.clone(),
            running: self.running.get(),
            connected: self.channel.client.connected(),
        }
    }

    pub fn stop(&self) {
        self.channel.stop();
    }

    pub fn wake(&self) {
        self.channel.changed.notify();
    }

    async fn wait(&self, generation: u64) -> Result<()> {
        if self.channel.stopped.get() {
            return Ok(());
        }
        let changed = pin!(self.channel.changed.changed(generation));
        let sleep = pin!(builtins::time::sleep(Duration::from_millis(
            self.bindings.email.interval_ms,
        )));
        match select(changed, sleep).await {
            Either::Left(_) => {}
            Either::Right((result, _)) => result?,
        }
        Ok(())
    }

    async fn diagnostic(&self, cause: &anyhow::Error) -> Result<()> {
        let mut bytes = serde_json::to_vec(&json!({
            "at":builtins::clock::wall_clock_now().await?.to_string(),
            "transport_error":cause.to_string(),
        }))?;
        bytes.push(b'\n');
        let mut rest = bytes.as_slice();
        while !rest.is_empty() {
            let count =
                builtins::pipe::write(rest, 2, rest.len() as u64, false)
                    .await?;
            ensure!(count != 0, "Transport diagnostic output closed");
            rest = rest
                .get(count as usize..)
                .context("Invalid diagnostic write count")?;
        }
        Ok(())
    }

    async fn collect(&self) -> Result<()> {
        while !self.channel.stopped.get() {
            let generation = self.channel.changed.generation();
            let result = async {
                let incoming = self.channel.receive().await?;
                self.channel.acknowledge(&incoming).await?;
                self.wake();
                Ok::<_, anyhow::Error>(())
            }
            .await;
            if self.channel.stopped.get() {
                break;
            }
            if let Err(cause) = result {
                self.diagnostic(&cause).await?;
                self.wait(generation).await?;
            }
        }
        Ok(())
    }

    async fn deliver(
        &self,
        processes: &Client,
        request: &Request,
    ) -> Result<()> {
        let channel = &self.channel;
        channel.validate(request)?;
        let config = self.configuration().await?;
        let policy = Policy::compile(&config).await?;
        if channel.journal.receipt(request).await?.is_some() {
            channel.journal.dequeue(&request.id()).await?;
            return Ok(());
        }
        if let Some(dispatch) = storage::read::<Dispatch>(
            channel.fs,
            &format!("{}/outbox/{}.json", channel.root, request.id()),
        )
        .await?
        .0
        {
            ensure!(
                dispatch.message.request_id == request.id(),
                "Mail delivery identity changed"
            );
            channel.send(&dispatch.message).await?;
            return Ok(());
        }
        let row = storage::read::<Inbox>(
            channel.fs,
            &format!(
                "{}/inbox/{}.json",
                channel.root,
                crate::request::digest(request.message_id.as_bytes()),
            ),
        )
        .await?
        .0
        .context("Mail inbox record absent")?;
        ensure!(
            row.incoming.request == *request,
            "Mail inbox contents changed"
        );
        channel.acknowledge(&row.incoming).await?;
        if row.automatic || request.sender == channel.identity.account {
            channel.journal.receive(request).await?;
            channel.journal.finish(request, &Outcome::Silent).await?;
            channel
                .journal
                .settle(&request.id(), QueueStatus::Silent)
                .await?;
            return Ok(());
        }
        if !authentication::verified(
            &row.authentication,
            &self.bindings.authentication_service,
            &request.sender,
        ) {
            channel.journal.receive(request).await?;
            channel
                .journal
                .finish(
                    request,
                    &Outcome::Unable {
                        reason: "메일 서버의 발신자 인증 결과를 확인해 주세요."
                            .into(),
                    },
                )
                .await?;
            channel
                .journal
                .event(request, json!({"sender_verified":false}))
                .await?;
            channel
                .journal
                .settle(&request.id(), QueueStatus::ContactRequired)
                .await?;
            return Ok(());
        }
        let history = channel.journal.history(request).await?;
        channel
            .journal
            .remember_conversation(request, &history)
            .await?;
        let directory = &self.bindings.directory;
        let model = Transport {
            processes,
            directory,
        };
        let router = crate::router::Router {
            policy: &policy,
            journal: &channel.journal,
            model: &model,
            processes,
            directory,
        };
        match router.route(request).await? {
            Outcome::Completed { text, .. } => {
                channel
                    .send(&Outgoing {
                        request_id: request.id(),
                        recipient: request.sender.clone(),
                        conversation: request.conversation.clone(),
                        text,
                        files: Vec::new(),
                    })
                    .await?;
            }
            Outcome::Silent => {
                channel
                    .journal
                    .settle(&request.id(), QueueStatus::Silent)
                    .await?
            }
            Outcome::Unable { reason } => {
                channel
                    .journal
                    .event(
                        request,
                        json!({"transport_failure":reason,"delivered":false}),
                    )
                    .await?;
                if let Err(cause) = router.notify(request).await {
                    channel.journal.event(request, json!({"contact_delivered":false,"contact_failure":cause.to_string()})).await?;
                }
                channel
                    .journal
                    .settle(&request.id(), QueueStatus::ContactRequired)
                    .await?;
            }
            _ => bail!("Router returned an unfinished tool request"),
        }
        Ok(())
    }

    async fn responses(&self, processes: &Client) -> Result<()> {
        while !self.channel.stopped.get() {
            let generation = self.channel.changed.generation();
            for request in self
                .channel
                .journal
                .pending(&self.channel.transport())
                .await?
            {
                if self.channel.stopped.get() {
                    break;
                }
                if let Err(cause) = self.deliver(processes, &request).await {
                    self.diagnostic(&cause).await?;
                }
            }
            self.wait(generation).await?;
        }
        Ok(())
    }

    pub async fn serve(&self) -> Result<()> {
        ensure!(!self.running.replace(true), "Mail responses already run");
        struct Running<'a>(&'a Cell<bool>);
        impl Drop for Running<'_> {
            fn drop(&mut self) {
                self.0.set(false);
            }
        }
        let _running = Running(&self.running);
        let (manager, client) = Manager::new(
            self.bindings.scratch.clone(),
            self.bindings.concurrency,
            Duration::from_millis(self.bindings.poll_ms),
        )?;
        let (result, cleanup) = join(
            async {
                let collect = pin!(self.collect());
                let responses = pin!(self.responses(&client));
                let (received, answered) =
                    match select(collect, responses).await {
                        Either::Left((result, responses)) => {
                            self.stop();
                            (result, responses.await)
                        }
                        Either::Right((result, collect)) => {
                            self.stop();
                            (collect.await, result)
                        }
                    };
                client.close();
                received.and(answered)
            },
            manager.serve(),
        )
        .await;
        self.channel.fs.flush().await?;
        result.and(cleanup)
    }
}
