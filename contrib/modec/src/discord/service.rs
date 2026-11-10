//! Desktop/modec/src/discord.rs::deliver/run. Retain the original pending
//! queue, owner reply suppression, conversation context and terminal states.

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::{cell::Cell, pin::pin, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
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
    router::Router,
    storage,
};

use super::{Discord, Dispatch, Inbox};

/// The same explicit process and credential bindings used by modec::discord.
/// A Host owns the service independently of the request that starts it.
#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Bindings {
    pub credential: String,
    pub intents: Option<u64>,
    pub directory: String,
    pub scratch: String,
    pub concurrency: usize,
    pub poll_ms: u64,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct Status {
    pub identity: Identity,
    pub running: bool,
    pub connected: bool,
}

pub struct Service {
    fs: Filesystem,
    channel: Discord,
    bindings: Bindings,
}

impl Service {
    async fn credential(
        fs: Filesystem,
        subject: &str,
        bindings: &Bindings,
    ) -> wasm_direct_core::result::Result<String> {
        // Read only the credential bound to this service owner.
        let root = storage::owner_root(subject)?;
        let prefix = format!("{root}/credentials/");
        let path = &bindings.credential;
        if !path.starts_with(&prefix)
            || path[prefix.len()..].is_empty()
            || path[prefix.len()..]
                .split('/')
                .any(|part| matches!(part, "" | "." | ".."))
            || path.contains('\\')
            || path.chars().any(char::is_control)
        {
            wasm_direct_core::error::bail!(
                PermissionDenied,
                "credential must belong to the service owner"
            );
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
            Discord::open(fs, subject, credential, bindings.intents).await?;
        let service = Self {
            fs,
            channel,
            bindings,
        };
        service.validate().await?;
        Ok(service)
    }

    async fn validate(&self) -> wasm_direct_core::result::Result<()> {
        async {
            let config = self.channel.configuration().await?;
            Policy::compile(&config).await?;
            Ok::<_, anyhow::Error>(())
        }
        .await
        .map_err(|error| wasm_direct_core::error::error!(Other, "{error}"))
    }

    pub fn status(&self) -> Status {
        Status {
            identity: self.channel.identity().clone(),
            running: self.channel.responding.get(),
            connected: self.channel.connected.get(),
        }
    }

    pub fn stop(&self) {
        self.channel.stop();
    }

    pub async fn probe(&self) -> wasm_direct_core::result::Result<()> {
        self.channel.probe().await
    }

    /// An explicit durable recovery wakes the existing response worker.
    pub fn wake(&self) {
        self.channel.changed.notify();
    }

    /// Join channel shutdown and process cleanup before the Host drops us.
    pub async fn serve(&self) -> Result<()> {
        let (manager, client) = Manager::new(
            self.bindings.scratch.clone(),
            self.bindings.concurrency,
            Duration::from_millis(self.bindings.poll_ms),
        )?;
        let (result, cleanup) = join(
            async {
                let result =
                    self.channel.serve(&client, &self.bindings.directory).await;
                client.close();
                result
            },
            manager.serve(),
        )
        .await;
        self.fs.flush().await?;
        result.and(cleanup)
    }
}

impl Discord {
    async fn configuration(&self) -> Result<Config> {
        let config = crate::settings::Settings::read(self.fs, &self.subject)
            .await?
            .config
            .context("Response configuration absent")?;
        ensure!(
            config.contact("discord", &self.identity.account).is_some(),
            "Authenticated transport account is absent from phonebook"
        );
        Ok(config)
    }

    /// Process one durable request with the configuration saved by its owner.
    /// The caller drives the process manager alongside this future.
    async fn deliver(
        &self,
        processes: &Client,
        directory: &str,
        request: &Request,
    ) -> Result<()> {
        // Validate
        self.validate_request(request)?;
        let config = self.configuration().await?;
        let policy = Policy::compile(&config).await?;

        // Resume an accepted but unacknowledged POST before querying owner
        // replies. Otherwise that very message can be mistaken for an owner
        // response and its confirmed delivery would be lost.
        if self.journal.receipt(request).await?.is_some() {
            self.journal.dequeue(&request.id()).await?;
            return Ok(());
        }
        let dispatch = storage::read::<Dispatch>(
            self.fs,
            &format!("{}/outbox/{}.json", self.root, request.id()),
        )
        .await?
        .0;
        if let Some(dispatch) = dispatch {
            ensure!(
                dispatch.message.request_id == request.id(),
                "Discord delivery identity changed"
            );
            self.send(&dispatch.message).await?;
            return Ok(());
        }
        if self.owner_answered(request).await? {
            return Ok(());
        }

        // Read
        let turns = config
            .routing
            .response
            .parameters
            .get("history_turns")
            .and_then(Value::as_u64)
            .context("Conversation history limit absent")?;
        self.remember_conversation(
            request,
            turns,
            config.routing.response.parameters.get("assistant_identity"),
        )
        .await?;
        let model = Transport {
            processes,
            directory,
        };
        let router = Router {
            policy: &policy,
            journal: &self.journal,
            model: &model,
            processes,
            directory,
        };

        // Dispatch
        match router.route(request).await? {
            Outcome::Completed { text, .. } => {
                let result = self
                    .send(&Outgoing {
                        request_id: request.id(),
                        recipient: request.sender.clone(),
                        conversation: request.conversation.clone(),
                        text,
                        files: Vec::new(),
                    })
                    .await;
                match result {
                    Ok(_) => {}
                    Err(error)
                        if *error.kind() == ErrorKind::Interrupted
                            && self
                                .journal
                                .record(&request.id())
                                .await?
                                .and_then(|record| record.queue)
                                .is_some_and(|queue| {
                                    queue.status == QueueStatus::Silent
                                }) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            Outcome::Silent => {
                self.journal
                    .settle(&request.id(), QueueStatus::Silent)
                    .await?;
            }
            Outcome::Unable { reason } => {
                self.journal
                    .event(
                        request,
                        json!({
                            "transport_failure":reason,"delivered":false,
                        }),
                    )
                    .await?;
                if let Err(error) = router.notify(request).await {
                    self.journal
                        .event(
                            request,
                            json!({
                                "contact_delivered":false,
                                "contact_failure":error.to_string(),
                            }),
                        )
                        .await?;
                }
                self.journal
                    .settle(&request.id(), QueueStatus::ContactRequired)
                    .await?;
            }
            _ => bail!("Router returned an unfinished tool request"),
        }
        Ok(())
    }

    async fn pending(&self, processes: &Client, directory: &str) -> Result<()> {
        for request in self.journal.pending(&self.transport()).await? {
            if self.stopped.get() {
                break;
            }
            if let Some(inbox) = storage::read::<Inbox>(
                self.fs,
                &format!("{}/inbox/{}.json", self.root, request.id()),
            )
            .await?
            .0
            {
                ensure!(
                    inbox.incoming.request == request,
                    "Discord incoming contents changed"
                );
                self.acknowledge(&inbox.incoming).await?;
            }
            self.deliver(processes, directory, &request).await?;
        }
        Ok(())
    }

    async fn responses(
        &self,
        processes: &Client,
        directory: &str,
    ) -> Result<()> {
        loop {
            let generation = self.changed.generation();
            if self.stopped.get() {
                return Ok(());
            }
            if let Err(error) = self.pending(processes, directory).await {
                // Preserve the original service diagnostic and retry interval.
                let value = json!({
                    "at":builtins::clock::wall_clock_now().await?.to_string(),
                    "transport_error":error.to_string(),
                });
                let mut bytes = serde_json::to_vec(&value)?;
                bytes.push(b'\n');
                let mut rest = bytes.as_slice();
                while !rest.is_empty() {
                    let count = builtins::pipe::write(
                        rest,
                        2,
                        rest.len() as u64,
                        false,
                    )
                    .await?;
                    ensure!(count != 0, "Transport diagnostic output closed");
                    rest = rest
                        .get(count as usize..)
                        .context("Invalid diagnostic write count")?;
                }
            }
            let changed = pin!(self.changed.changed(generation));
            let sleep = pin!(builtins::time::sleep(Duration::from_secs(2)));
            match select(changed, sleep).await {
                Either::Left(_) => {}
                Either::Right((result, _)) => result?,
            }
        }
    }

    /// Run gateway and response processing together. Stop closes the gateway
    /// and finishes the current durable request; the caller owns child cleanup.
    pub async fn serve(
        &self,
        processes: &Client,
        directory: &str,
    ) -> Result<()> {
        ensure!(
            !self.serving.get() && !self.running.get(),
            "Discord gateway already runs"
        );
        ensure!(
            !self.responding.replace(true),
            "Discord responses already run"
        );
        struct Responding<'a>(&'a Cell<bool>);
        impl Drop for Responding<'_> {
            fn drop(&mut self) {
                self.0.set(false);
            }
        }
        let _responding = Responding(&self.responding);
        // The original Config::load validates the complete policy before the
        // gateway starts, even when the transport queue is empty.
        {
            let config = self.configuration().await?;
            Policy::compile(&config).await?;
        }
        let gateway = pin!(self.run());
        let responses = pin!(self.responses(processes, directory));
        let (gateway, responses) = match select(gateway, responses).await {
            Either::Left((result, responses)) => {
                self.stop();
                (result, responses.await)
            }
            Either::Right((result, gateway)) => {
                self.stop();
                (gateway.await, result)
            }
        };
        responses?;
        gateway?;
        Ok(())
    }
}
