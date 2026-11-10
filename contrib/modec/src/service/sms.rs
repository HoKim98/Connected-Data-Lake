//! The modem job owner implements the same Channel contract as Discord.
//! Original service::handle receipts and pending records remain durable.

use alloc::{collections::BTreeMap, format, string::String, vec::Vec};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use wasm_direct_core::{
    error::{ErrorKind, bail, error},
    result::Result,
};

use crate::{
    Journal, Outcome, Request,
    channel::{
        Capabilities, Channel, Content, Identity, Incoming, Outgoing, Receipt,
    },
    journal::QueueStatus,
    request::digest,
    storage,
    sync::Lock,
};

use super::Client;

#[derive(Deserialize, Serialize)]
struct Acknowledged {
    incoming: Incoming,
}

pub struct Sms {
    identity: Identity,
    device: Client,
    journal: Journal,
    root: String,
    receiving: Lock<()>,
    sending: Lock<()>,
    acknowledging: Lock<()>,
}

impl Sms {
    /// The device carries its original owner journal; callers cannot bind an
    /// already opened port to another subject or another account.
    pub fn new(device: Client) -> Self {
        let journal = device.journal().clone();
        let identity = Identity {
            transport: "sms".into(),
            account: device.account().into(),
        };
        let root = format!(
            "{}/channels/sms/{}",
            journal.directory(),
            digest(identity.account.as_bytes())
        );
        Self {
            identity,
            device,
            journal,
            root,
            receiving: Lock::new(()),
            sending: Lock::new(()),
            acknowledging: Lock::new(()),
        }
    }

    fn validate(&self, request: &Request) -> Result<()> {
        request.validate()?;
        if request.transport != self.identity.transport
            || request.account != self.identity.account
            || request.conversation != self.identity.account
        {
            bail!(PermissionDenied, "SMS request belongs to another channel");
        }
        Ok(())
    }

    fn acknowledgement(&self, incoming: &Incoming) -> Result<String> {
        self.validate(&incoming.request)?;
        if incoming.id != incoming.request.id() || !incoming.files.is_empty() {
            bail!(InvalidInput, "SMS incoming identity changed");
        }
        Ok(format!("{}/acknowledged/{}.json", self.root, incoming.id))
    }

    fn receipt(&self, value: &Value, conversation: &str) -> Result<Receipt> {
        let receipt = if value.get("transport").is_some() {
            serde_json::from_value::<Receipt>(value.clone())?
        } else {
            let response = value["modem_response"]
                .as_str()
                .ok_or(ErrorKind::InvalidData)?;
            if !crate::modem::ok(response) {
                bail!(InvalidData, "SMS modem acceptance is absent");
            }
            let reference = response
                .lines()
                .find_map(|line| line.trim().strip_prefix("+CMGS:"))
                .and_then(|line| line.split(',').next())
                .map(str::trim)
                .ok_or(ErrorKind::InvalidData)?;
            if reference.is_empty()
                || !reference.bytes().all(|byte| byte.is_ascii_digit())
            {
                bail!(InvalidData, "SMS modem reference is absent");
            }
            Receipt {
                transport: self.identity.transport.clone(),
                account: self.identity.account.clone(),
                message_id: reference.into(),
                conversation: conversation.into(),
                details: BTreeMap::from([(
                    "modem_response".into(),
                    response.into(),
                )]),
            }
        };
        receipt.validate(&self.identity)?;
        if receipt.conversation != conversation {
            bail!(InvalidData, "SMS receipt belongs to another conversation");
        }
        Ok(receipt)
    }
}

impl Channel for Sms {
    fn identity(&self) -> &Identity {
        &self.identity
    }

    async fn capabilities(&self) -> Result<Capabilities> {
        self.device
            .started()
            .await
            .map_err(|cause| error!(BrokenPipe, "{cause}"))?;
        Ok(Capabilities {
            text: true,
            voice: false,
            files: false,
            maximum_bytes: 0,
        })
    }

    async fn receive(&self) -> Result<Incoming> {
        let _receive = self.receiving.lock().await;
        self.device
            .started()
            .await
            .map_err(|cause| error!(BrokenPipe, "{cause}"))?;
        loop {
            let generation = self.device.generation();
            for request in self.journal.pending(&self.identity.account).await? {
                self.validate(&request)?;
                let incoming = Incoming {
                    id: request.id(),
                    request,
                    files: Vec::new(),
                };
                let path = self.acknowledgement(&incoming)?;
                if let Some(previous) = storage::read::<Acknowledged>(
                    self.journal.filesystem(),
                    &path,
                )
                .await?
                .0
                {
                    if previous.incoming != incoming {
                        bail!(
                            AlreadyExists,
                            "SMS acknowledgement contents changed"
                        );
                    }
                    continue;
                }
                self.journal
                    .describe(
                        &incoming.request,
                        &Content {
                            text: incoming.request.text.clone(),
                            files: Vec::new(),
                        },
                    )
                    .await?;
                if !self.device.ready() {
                    bail!(BrokenPipe, "SMS device stopped");
                }
                return Ok(incoming);
            }
            if !self.device.ready() {
                bail!(BrokenPipe, "SMS device stopped");
            }
            self.device.changed(generation).await;
        }
    }

    async fn acknowledge(&self, incoming: &Incoming) -> Result<()> {
        let _acknowledge = self.acknowledging.lock().await;
        let path = self.acknowledgement(incoming)?;
        let record = self
            .journal
            .record(&incoming.id)
            .await?
            .ok_or(ErrorKind::NotFound)?;
        if record.request != incoming.request || record.queue.is_none() {
            bail!(InvalidData, "SMS request is not durable");
        }
        // Journal's publication loop also covers two handles acknowledging
        // the same provider message. No provider deletion occurs here.
        for _ in 0..64 {
            let (previous, key) =
                storage::read::<Acknowledged>(self.journal.filesystem(), &path)
                    .await?;
            if let Some(previous) = previous {
                if previous.incoming != *incoming {
                    bail!(
                        AlreadyExists,
                        "SMS acknowledgement contents changed"
                    );
                }
                return Ok(());
            }
            let next = Acknowledged {
                incoming: incoming.clone(),
            };
            match storage::write(
                self.journal.filesystem(),
                &path,
                &next,
                key.as_deref(),
            )
            .await
            {
                Ok(()) => {
                    self.device.notify();
                    return Ok(());
                }
                Err(cause) if storage::retry(&cause) => continue,
                Err(cause) => return Err(cause),
            }
        }
        bail!(WouldBlock, "SMS acknowledgement changed during publication")
    }

    async fn send(&self, message: &Outgoing) -> Result<Receipt> {
        let _send = self.sending.lock().await;
        let record = self
            .journal
            .record(&message.request_id)
            .await?
            .ok_or(ErrorKind::NotFound)?;
        let request = &record.request;
        self.validate(request)?;
        if request.read_only
            || message.recipient != request.sender
            || message.conversation != request.conversation
            || !message.files.is_empty()
            || !matches!(&record.outcome,Some(Outcome::Completed {text,..}) if text == &message.text)
        {
            bail!(
                PermissionDenied,
                "SMS output does not match the authorized response"
            );
        }
        if let Some(delivery) = &record.delivery {
            if delivery.text != message.text {
                bail!(AlreadyExists, "SMS delivery contents changed");
            }
            let receipt =
                self.receipt(&delivery.receipt, &message.conversation)?;
            if record.queue.is_some() {
                self.journal.dequeue(&message.request_id).await?;
            }
            return Ok(receipt);
        }
        if !record.started
            || record.queue.as_ref().is_some_and(|queue| {
                queue.transport != self.identity.account
                    || queue.status != QueueStatus::Pending
            })
        {
            bail!(InvalidInput, "SMS response has no active durable request");
        }
        self.device
            .started()
            .await
            .map_err(|cause| error!(BrokenPipe, "{cause}"))?;
        let value = self
            .device
            .send_sms(&message.recipient, &message.text)
            .await
            .map_err(|cause| error!(Other, "{cause}"))?;
        let receipt = self.receipt(&value, &message.conversation)?;
        self.journal
            .delivered(request, &message.text, &serde_json::to_value(&receipt)?)
            .await?;
        // Original private-control Submit may have no inbox queue. Do not
        // create a queue or introduce retries for that explicit submission.
        if record.queue.is_some() {
            self.journal.dequeue(&message.request_id).await?;
        }
        self.device.notify();
        Ok(receipt)
    }
}
