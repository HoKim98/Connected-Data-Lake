//! Mail inbox and receipts stored with the same channel journal as Discord.

use alloc::{collections::BTreeMap, format, string::String, vec::Vec};
use core::{cell::Cell, pin::pin, time::Duration};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    futures::future::{Either, select},
    result::Result,
};
use wasm_direct_fs::Filesystem;

use crate::{
    Journal, Outcome, Request,
    channel::{
        Capabilities, Channel, Content, File, Identity, Incoming, Outgoing,
        Receipt,
    },
    journal::QueueStatus,
    request::digest,
    storage,
    sync::{Lock, Signal},
};

pub mod authentication;
mod receive;
mod service;
pub mod wire;

pub use self::service::{Bindings, Service, Status};
use self::{
    receive::Receiving,
    wire::{Client, Creation, Kind, field, list},
};

#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub mail: wire::Binding,
    pub received_after: String,
    pub interval_ms: u64,
}

#[derive(Deserialize, Serialize)]
struct Inbox {
    incoming: Incoming,
    subject: String,
    message_ids: Vec<String>,
    references: Vec<String>,
    acknowledged: bool,
    #[serde(default)]
    automatic: bool,
    #[serde(default)]
    authentication: Vec<String>,
}

#[derive(Deserialize, Serialize)]
struct Dispatch {
    message: Outgoing,
    message_id: String,
    draft_attempted: bool,
    draft: Option<String>,
    submission_attempted: bool,
    receipt: Option<Receipt>,
}

pub struct Email {
    fs: Filesystem,
    journal: Journal,
    root: String,
    objects: String,
    identity: Identity,
    client: Client,
    binding: Binding,
    sending: Lock<()>,
    receiving: Lock<Receiving>,
    acknowledging: Lock<()>,
    changed: Signal,
    stopped: Cell<bool>,
}

pub(super) fn mailbox(value: &str) -> Result<()> {
    if value.is_empty()
        || value.matches('@').count() != 1
        || value.chars().any(|c| c.is_control() || c.is_whitespace())
        || value.contains(['<', '>', ',', ';', '\\', '"'])
        || value.split('@').any(str::is_empty)
    {
        bail!(InvalidInput, "mail address is invalid");
    }
    Ok(())
}

impl Email {
    pub async fn open(
        fs: Filesystem,
        subject: &str,
        binding: Binding,
        credential: String,
    ) -> Result<Self> {
        let client = Client::open(binding.mail.clone(), credential).await?;
        Self::open_at(fs, subject, binding, client).await
    }

    async fn open_at(
        fs: Filesystem,
        subject: &str,
        binding: Binding,
        client: Client,
    ) -> Result<Self> {
        if binding.interval_ms == 0
            || !binding.received_after.ends_with('Z')
            || binding.received_after.parse::<jiff::Timestamp>().is_err()
        {
            bail!(InvalidInput, "mail receive range or interval is invalid");
        }
        let owner = storage::owner_root(subject)?;
        let identity = Identity {
            transport: "email".into(),
            account: binding.mail.address.clone(),
        };
        Ok(Self {
            fs,
            journal: Journal::open(fs, subject).await?,
            root: format!(
                "{owner}/email/{}",
                digest(identity.account.as_bytes())
            ),
            objects: format!("{owner}/objects"),
            identity,
            client,
            binding,
            sending: Lock::new(()),
            receiving: Lock::new(Receiving::default()),
            acknowledging: Lock::new(()),
            changed: Signal::default(),
            stopped: Cell::new(false),
        })
    }

    pub fn stop(&self) {
        self.stopped.set(true);
        self.client.stop();
        self.changed.notify();
    }

    fn transport(&self) -> String {
        format!("email:{}", self.identity.account)
    }

    fn validate(&self, request: &Request) -> Result<()> {
        request.validate()?;
        if request.transport != self.identity.transport
            || request.account != self.identity.account
            || request.result_schema.is_some()
        {
            bail!(InvalidInput, "mail request belongs to another channel");
        }
        Ok(())
    }

    async fn object(&self, bytes: &[u8]) -> Result<String> {
        let key = digest(bytes);
        let object = format!("{}/{key}", self.objects);
        match self.fs.stat(&object).await {
            Ok(stat) => {
                if stat.object != key || stat.size != bytes.len() as u64 {
                    bail!(InvalidData, "mail attachment content changed");
                }
            }
            Err(cause) if *cause.kind() == ErrorKind::NotFound => {
                self.fs.write_if(&object, bytes, None).await?;
            }
            Err(cause) => return Err(cause),
        }
        Ok(object)
    }

    async fn store(&self, email: &Value) -> Result<Inbox> {
        let sender = list(email, "from")?;
        if sender.len() != 1 {
            bail!(InvalidData, "mail message requires one sender");
        }
        let sender = field(&sender[0], "email")?;
        mailbox(sender)?;
        let subject = email["subject"].as_str().unwrap_or_default();
        let mut text = String::new();
        let mut files = Vec::new();
        let mut total = 0usize;
        let mut attachment_bytes = 0usize;
        let mut parts = Vec::new();
        let text_body = list(email, "textBody")?;
        let body = if text_body.is_empty() {
            list(email, "htmlBody")?
        } else {
            text_body
        };
        // JMAP textBody also includes inline images, audio, video and HTML.
        // Only textual parts have bodyValues; the others use blob download.
        for part in body {
            let media_type = field(part, "type")?;
            if !matches!(media_type, "text/plain" | "text/html") {
                parts.push(part);
                continue;
            }
            let body = &email["bodyValues"][field(part, "partId")?];
            if body["isTruncated"] == true || body["isEncodingProblem"] == true
            {
                bail!(InvalidData, "mail text was not received completely");
            }
            let value = body["value"].as_str().ok_or(ErrorKind::InvalidData)?;
            total = total
                .checked_add(value.len())
                .and_then(|total| {
                    total.checked_add(usize::from(!text.is_empty()))
                })
                .ok_or(ErrorKind::InvalidData)?;
            if total > self.binding.mail.maximum_bytes {
                bail!(InvalidData, "mail contents exceed their allowance");
            }
            if !text.is_empty() {
                text.push('\n');
            }
            text.push_str(value);
            if media_type == "text/html" {
                files.push(File {
                    name: format!("message-{}.html", files.len() + 1),
                    media_type: media_type.into(),
                    bytes: value.len() as u64,
                    object: self.object(value.as_bytes()).await?,
                });
            }
        }
        parts.extend(list(email, "attachments")?);
        let mut seen = BTreeMap::new();
        for part in parts {
            let blob = field(part, "blobId")?;
            if let Some(id) = part["partId"].as_str() {
                if seen.insert(id, ()).is_some() {
                    continue;
                }
            }
            let media_type = field(part, "type")?;
            let fallback = format!(
                "attachment-{}.{}",
                files.len() + 1,
                match media_type {
                    "image/png" => "png",
                    "image/jpeg" => "jpg",
                    "image/gif" => "gif",
                    "image/webp" => "webp",
                    "audio/mpeg" => "mp3",
                    "audio/ogg" => "ogg",
                    "video/mp4" => "mp4",
                    "application/pdf" => "pdf",
                    _ => "bin",
                }
            );
            let name = part["name"]
                .as_str()
                .filter(|name| !name.is_empty())
                .unwrap_or(&fallback);
            if name.len() > 1024
                || name.contains(['/', '\\'])
                || matches!(name, "." | "..")
                || name.chars().any(char::is_control)
            {
                bail!(InvalidData, "mail attachment name is invalid");
            }
            let size = part["size"].as_u64().ok_or(ErrorKind::InvalidData)?;
            let size =
                usize::try_from(size).map_err(|_| ErrorKind::InvalidData)?;
            total = total.checked_add(size).ok_or(ErrorKind::InvalidData)?;
            attachment_bytes = attachment_bytes
                .checked_add(size)
                .ok_or(ErrorKind::InvalidData)?;
            if total > self.binding.mail.maximum_bytes
                || attachment_bytes > self.client.maximum_bytes()
            {
                bail!(InvalidData, "mail contents exceed their allowance");
            }
            let bytes =
                self.client.download(blob, name, media_type, size).await?;
            files.push(File {
                name: name.into(),
                media_type: media_type.into(),
                bytes: size as u64,
                object: self.object(&bytes).await?,
            });
        }
        self.fs.flush().await?;
        let request = Request {
            transport: self.identity.transport.clone(),
            account: self.identity.account.clone(),
            sender: sender.into(),
            conversation: field(email, "threadId")?.into(),
            message_id: field(email, "id")?.into(),
            text: if subject.is_empty() {
                text.clone()
            } else {
                format!("{subject}\n\n{text}")
            },
            result_schema: None,
            read_only: false,
        };
        let incoming = Incoming {
            id: request.id(),
            request,
            files,
        };
        self.journal
            .describe(
                &incoming.request,
                &Content {
                    text,
                    files: incoming.files.clone(),
                },
            )
            .await?;
        Ok(Inbox {
            incoming,
            subject: subject.into(),
            message_ids: serde_json::from_value(email["messageId"].clone())
                .unwrap_or_default(),
            references: serde_json::from_value(email["references"].clone())
                .unwrap_or_default(),
            acknowledged: false,
            automatic: email["header:Auto-Submitted:asText"]
                .as_str()
                .is_some_and(|value| !value.trim().eq_ignore_ascii_case("no"))
                || email["header:List-Id:asText"]
                    .as_str()
                    .is_some_and(|value| !value.trim().is_empty()),
            authentication: serde_json::from_value(
                email["header:Authentication-Results:asText:all"].clone(),
            )
            .unwrap_or_default(),
        })
    }

    async fn publish(&self, row: &Inbox) -> Result<()> {
        self.journal
            .incoming(
                &self.transport(),
                &row.incoming.id,
                &row.incoming.request,
            )
            .await?;
        Ok(())
    }

    async fn draft(&self, row: &Inbox, dispatch: &Dispatch) -> Result<Value> {
        let mut attachments = Vec::new();
        let mut total = dispatch.message.text.len();
        let mut attachment_bytes = 0usize;
        if total > self.binding.mail.maximum_bytes {
            bail!(InvalidInput, "mail response exceeds its allowance");
        }
        for file in &dispatch.message.files {
            let Some(key) =
                file.object.strip_prefix(&format!("{}/", self.objects))
            else {
                bail!(
                    PermissionDenied,
                    "mail attachment belongs to another owner"
                );
            };
            if key.len() != 64
                || !key.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                bail!(InvalidInput, "mail attachment object is invalid");
            }
            let (bytes, actual) = self.fs.read_keyed(&file.object).await?;
            if actual != key || bytes.len() as u64 != file.bytes {
                bail!(InvalidData, "mail attachment changed");
            }
            total = total
                .checked_add(bytes.len())
                .ok_or(ErrorKind::InvalidData)?;
            attachment_bytes = attachment_bytes
                .checked_add(bytes.len())
                .ok_or(ErrorKind::InvalidData)?;
            if total > self.binding.mail.maximum_bytes
                || attachment_bytes > self.client.maximum_bytes()
            {
                bail!(InvalidInput, "mail response exceeds its allowance");
            }
            let blob = self.client.upload(&bytes, &file.media_type).await?;
            attachments.push(json!({
                "blobId":blob,"type":file.media_type,
                "name":file.name,"disposition":"attachment",
            }));
        }
        let mut references = row.references.clone();
        references.extend(row.message_ids.clone());
        let subject = if row.subject.to_ascii_lowercase().starts_with("re:") {
            row.subject.clone()
        } else {
            format!("Re: {}", row.subject)
        };
        Ok(json!({
            "mailboxIds":{self.client.drafts.clone():true},
            "keywords":{"$draft":true,"$seen":true},
            "messageId":[dispatch.message_id],
            "inReplyTo":row.message_ids,"references":references,
            "from":[{"email":self.client.address()}],
            "to":[{"email":dispatch.message.recipient}],
            "subject":subject,"header:Auto-Submitted:asText":"auto-replied",
            "textBody":[{"partId":"text","type":"text/plain"}],
            "bodyValues":{"text":{"value":dispatch.message.text}},
            "attachments":attachments,
        }))
    }

    async fn verify_draft(&self, id: &str, dispatch: &Dispatch) -> Result<()> {
        let draft = self.client.get(Kind::Email, id).await?;
        let from = list(&draft, "from")?;
        let to = list(&draft, "to")?;
        let parts = list(&draft, "textBody")?;
        let files = list(&draft, "attachments")?;
        if draft["messageId"] != json!([dispatch.message_id])
            || from.len() != 1
            || from[0]["email"] != self.client.address()
            || to.len() != 1
            || to[0]["email"] != dispatch.message.recipient
            || parts.len() != 1
            || files.len() != dispatch.message.files.len()
        {
            bail!(InvalidData, "mail draft differs from its response");
        }
        let body = &draft["bodyValues"][field(&parts[0], "partId")?];
        if body["isTruncated"] == true
            || body["isEncodingProblem"] == true
            || body["value"]
                .as_str()
                .map(|text| text.replace("\r\n", "\n"))
                != Some(dispatch.message.text.replace("\r\n", "\n"))
        {
            bail!(InvalidData, "mail draft body differs from its response");
        }
        for (part, file) in files.iter().zip(&dispatch.message.files) {
            if part["name"] != file.name
                || part["type"] != file.media_type
                || part["size"] != file.bytes
            {
                bail!(InvalidData, "mail draft attachment differs");
            }
            let bytes = self
                .client
                .download(
                    field(part, "blobId")?,
                    &file.name,
                    &file.media_type,
                    usize::try_from(file.bytes)
                        .map_err(|_| ErrorKind::InvalidData)?,
                )
                .await?;
            if file.object != format!("{}/{}", self.objects, digest(&bytes)) {
                bail!(InvalidData, "mail draft attachment content differs");
            }
        }
        Ok(())
    }
}

impl Channel for Email {
    fn identity(&self) -> &Identity {
        &self.identity
    }

    async fn capabilities(&self) -> Result<Capabilities> {
        Ok(Capabilities {
            text: true,
            voice: false,
            files: self.client.maximum_bytes() != 0,
            maximum_bytes: self.client.maximum_bytes() as u64,
        })
    }

    async fn receive(&self) -> Result<Incoming> {
        let mut receive = self.receiving.lock().await;
        loop {
            let generation = self.changed.generation();
            if self.stopped.get() {
                bail!(BrokenPipe, "mail channel is stopped");
            }
            if let Some(incoming) = self.scan(&mut receive).await? {
                return Ok(incoming);
            }
            let changed = pin!(self.changed.changed(generation));
            let sleep = pin!(builtins::time::sleep(Duration::from_millis(
                self.binding.interval_ms
            ),));
            match select(changed, sleep).await {
                Either::Left(_) => {}
                Either::Right((result, _)) => result?,
            }
        }
    }

    async fn acknowledge(&self, incoming: &Incoming) -> Result<()> {
        let _acknowledge = self.acknowledging.lock().await;
        self.validate(&incoming.request)?;
        if incoming.id != incoming.request.id() {
            bail!(InvalidInput, "mail inbox identity changed");
        }
        let path = format!(
            "{}/inbox/{}.json",
            self.root,
            digest(incoming.request.message_id.as_bytes())
        );
        let (row, key) = storage::read::<Inbox>(self.fs, &path).await?;
        let mut row = row.ok_or(ErrorKind::NotFound)?;
        let record = self
            .journal
            .record(&incoming.id)
            .await?
            .ok_or(ErrorKind::NotFound)?;
        if row.incoming != *incoming
            || record.request != incoming.request
            || record.queue.is_none()
        {
            bail!(InvalidData, "mail request is not durable");
        }
        if !row.acknowledged {
            row.acknowledged = true;
            storage::write(self.fs, &path, &row, key.as_deref()).await?;
        }
        Ok(())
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
            || request.id() != message.request_id
            || message.recipient != request.sender
            || message.conversation != request.conversation
            || !matches!(&record.outcome, Some(Outcome::Completed { text, .. })
                if text == &message.text)
        {
            bail!(
                PermissionDenied,
                "mail output differs from the authorized response"
            );
        }
        let path = format!("{}/outbox/{}.json", self.root, request.id());
        let (previous, mut key) =
            storage::read::<Dispatch>(self.fs, &path).await?;
        let mut dispatch = if let Some(previous) = previous {
            if previous.message != *message {
                bail!(AlreadyExists, "mail delivery contents changed");
            }
            previous
        } else {
            if !record.started
                || !record.queue.as_ref().is_some_and(|queue| {
                    queue.transport == self.transport()
                        && queue.status == QueueStatus::Pending
                })
            {
                bail!(InvalidInput, "mail response has no active request");
            }
            let mut nonce = [0u8; 32];
            builtins::clock::fill_random(&mut nonce).await?;
            Dispatch {
                message: message.clone(),
                message_id: format!(
                    "{}@{}",
                    digest(&nonce),
                    self.client.address().split('@').nth(1).unwrap_or_default()
                ),
                draft_attempted: false,
                draft: None,
                submission_attempted: false,
                receipt: None,
            }
        };
        if dispatch.receipt.is_none() {
            let inbox_path = format!(
                "{}/inbox/{}.json",
                self.root,
                digest(request.message_id.as_bytes())
            );
            let row = storage::read::<Inbox>(self.fs, &inbox_path)
                .await?
                .0
                .ok_or(ErrorKind::NotFound)?;
            if row.incoming.request != *request {
                bail!(InvalidData, "mail request changed");
            }
            if dispatch.draft.is_none() {
                if dispatch.draft_attempted {
                    let ids = self
                        .client
                        .query(
                            Kind::Email,
                            json!({
                                "header":["Message-ID",dispatch.message_id],
                            }),
                            0,
                            2,
                        )
                        .await?;
                    if ids.len() != 1 {
                        bail!(
                            WouldBlock,
                            "mail draft has no unique confirmation"
                        );
                    }
                    self.verify_draft(&ids[0], &dispatch).await?;
                    dispatch.draft = Some(ids[0].clone());
                } else {
                    let draft = self.draft(&row, &dispatch).await?;
                    dispatch.draft_attempted = true;
                    storage::write(self.fs, &path, &dispatch, key.as_deref())
                        .await?;
                    key = storage::read::<Dispatch>(self.fs, &path).await?.1;
                    match self.client.create(Kind::Email, draft).await? {
                        Creation::Created(id) => dispatch.draft = Some(id),
                        Creation::Rejected(cause) => {
                            dispatch.draft_attempted = false;
                            storage::write(
                                self.fs,
                                &path,
                                &dispatch,
                                key.as_deref(),
                            )
                            .await?;
                            bail!(Other, "mail draft rejected: {cause}");
                        }
                    }
                }
                storage::write(self.fs, &path, &dispatch, key.as_deref())
                    .await?;
                key = storage::read::<Dispatch>(self.fs, &path).await?.1;
            }
            let draft =
                dispatch.draft.as_deref().ok_or(ErrorKind::InvalidData)?;
            let submission = if dispatch.submission_attempted {
                let ids = self.client.query(Kind::EmailSubmission, json!({
                    "emailIds":[draft],"identityIds":[self.client.identity],
                }), 0, 2).await?;
                if ids.len() != 1 {
                    bail!(
                        WouldBlock,
                        "mail submission has no unique confirmation"
                    );
                }
                let value =
                    self.client.get(Kind::EmailSubmission, &ids[0]).await?;
                if value["emailId"] != draft
                    || value["identityId"] != self.client.identity
                    || value["undoStatus"] == "canceled"
                {
                    bail!(
                        InvalidData,
                        "mail submission differs from its response"
                    );
                }
                ids[0].clone()
            } else {
                dispatch.submission_attempted = true;
                storage::write(self.fs, &path, &dispatch, key.as_deref())
                    .await?;
                key = storage::read::<Dispatch>(self.fs, &path).await?.1;
                match self
                    .client
                    .create(
                        Kind::EmailSubmission,
                        json!({
                        "emailId":draft,"identityId":self.client.identity,
                        }),
                    )
                    .await?
                {
                    Creation::Created(id) => id,
                    Creation::Rejected(cause) => {
                        dispatch.submission_attempted = false;
                        storage::write(
                            self.fs,
                            &path,
                            &dispatch,
                            key.as_deref(),
                        )
                        .await?;
                        bail!(Other, "mail submission rejected: {cause}");
                    }
                }
            };
            dispatch.receipt = Some(Receipt {
                transport: self.identity.transport.clone(),
                account: self.identity.account.clone(),
                message_id: submission,
                conversation: message.conversation.clone(),
                details: BTreeMap::from([
                    ("email_id".into(), draft.into()),
                    ("submitted".into(), true.into()),
                ]),
            });
            storage::write(self.fs, &path, &dispatch, key.as_deref()).await?;
        }
        let receipt = dispatch.receipt.ok_or(ErrorKind::InvalidData)?;
        receipt.validate(&self.identity)?;
        self.journal
            .delivered(request, &message.text, &serde_json::to_value(&receipt)?)
            .await?;
        self.journal.dequeue(&request.id()).await?;
        Ok(receipt)
    }
}
