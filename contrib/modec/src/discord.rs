//! Discord gateway and delivery through the existing eDMA TLS client.
//!
//! Resume advances after inbox durability. An uncertain POST is reconciled
//! by its nonce and is never blindly repeated after a process restart.

use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::{cell::Cell, future::Future, pin::pin, time::Duration};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind, bail, error},
    futures::future::{Either, select},
    result::Result,
};
use wasm_direct_fs::Filesystem;
use wasm_direct_tls::{
    Request as HttpRequest,
    websocket::{Client, Sender},
};

use crate::{
    Journal, Outcome, Request,
    channel::{
        Capabilities, Channel, Content, File, Identity, Incoming, Outgoing,
        Receipt,
    },
    journal::QueueStatus,
    network,
    request::digest,
    storage,
    sync::{Lock, Signal},
};

const FILE_LIMIT: usize = 10 << 20;
const RESPONSE_LIMIT: usize = 16 << 20;

mod service;

pub use self::service::{Bindings, Service, Status};

#[derive(Clone, Default, Deserialize, Serialize)]
struct Resume {
    session: Option<String>,
    url: Option<String>,
    sequence: Option<u64>,
}

#[derive(Deserialize, Serialize)]
struct Inbox {
    incoming: Incoming,
    #[serde(default)]
    content: Option<Content>,
    acknowledged: bool,
    fingerprint: String,
}

#[derive(Deserialize, Serialize)]
struct Dispatch {
    message: Outgoing,
    nonce: String,
    receipt: Option<Receipt>,
}

struct HttpFailure {
    error: Error,
    rejected: bool,
}

impl From<Error> for HttpFailure {
    fn from(error: Error) -> Self {
        Self {
            error,
            rejected: false,
        }
    }
}

impl From<ErrorKind> for HttpFailure {
    fn from(error: ErrorKind) -> Self {
        Error::from(error).into()
    }
}

impl From<serde_json::Error> for HttpFailure {
    fn from(error: serde_json::Error) -> Self {
        Error::from(error).into()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionEnd {
    Reconnect,
    Invalidated,
    Closed,
    Stopped,
    Probed,
}

pub struct Discord {
    fs: Filesystem,
    subject: String,
    root: String,
    identity: Identity,
    journal: Journal,
    credential: String,
    intents: Option<u64>,
    api: String,
    gateway: String,
    ca_pem: Vec<u8>,
    rest: Lock<u64>,
    sending: Lock<()>,
    receiving: Lock<()>,
    changed: Signal,
    stopped: Cell<bool>,
    running: Cell<bool>,
    connected: Cell<bool>,
    serving: Cell<bool>,
    responding: Cell<bool>,
}

fn snowflake(value: &str) -> Result<u64> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        bail!(InvalidData, "Discord identity must be a snowflake");
    }
    let id = value.parse::<u64>().map_err(|_| ErrorKind::InvalidData)?;
    if id == 0 {
        bail!(InvalidData, "Discord identity is empty");
    }
    Ok(id)
}

fn field<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    value
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| ErrorKind::InvalidData.into())
}

fn gateway_url(value: &str) -> Result<String> {
    let host = value
        .strip_prefix("wss://")
        .unwrap_or("")
        .trim_end_matches('/');
    if (host == "gateway.discord.gg" || host.ends_with(".discord.gg"))
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Ok(format!("wss://{host}/?v=10&encoding=json"));
    }
    bail!(PermissionDenied, "Discord gateway origin is not allowed")
}

fn attachment_url(value: &str) -> Result<()> {
    if let Some(rest) = value.strip_prefix("https://")
        && let Some((host, path)) = rest.split_once('/')
        && matches!(host, "cdn.discordapp.com" | "media.discordapp.net")
        && path.starts_with("attachments/")
        && !value.chars().any(char::is_control)
    {
        return Ok(());
    }
    bail!(PermissionDenied, "Discord attachment origin is not allowed")
}

fn filename(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 255
        || matches!(value, "." | "..")
        || value
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\' | '"'))
    {
        bail!(InvalidInput, "attachment name is invalid");
    }
    Ok(())
}

async fn bounded<T>(
    seconds: u64,
    work: impl Future<Output = Result<T>>,
) -> Result<T> {
    // Follow webui::stream: the caller retains the socket, aborts a pending
    // operation through eDMA, and explicitly awaits the socket close.
    let work = pin!(work);
    let deadline = pin!(async {
        wasm_direct_core::future::yield_now().await;
        builtins::time::sleep(Duration::from_secs(seconds)).await
    });
    match select(work, deadline).await {
        Either::Left((result, _)) => result,
        Either::Right((result, _)) => {
            result?;
            bail!(TimedOut, "Discord gateway handshake timed out");
        }
    }
}

impl Discord {
    /// Credentials stay with the caller's service; they are never written to
    /// journal records. Bot gateway intents must be granted by Discord.
    pub async fn open(
        fs: Filesystem,
        subject: &str,
        credential: String,
        intents: Option<u64>,
    ) -> Result<Self> {
        Self::open_at(
            fs,
            subject,
            credential,
            intents,
            "https://discord.com/api/v10".into(),
            Vec::new(),
        )
        .await
    }

    async fn open_at(
        fs: Filesystem,
        subject: &str,
        credential: String,
        intents: Option<u64>,
        api: String,
        ca_pem: Vec<u8>,
    ) -> Result<Self> {
        if credential.trim().is_empty()
            || credential.len() > 2048
            || credential.chars().any(char::is_control)
            || (credential.starts_with("Bot ") && intents.is_none())
        {
            bail!(
                InvalidInput,
                "Discord credential or gateway intents are invalid"
            );
        }
        // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며"
        let config = crate::settings::Settings::read(fs, subject)
            .await?
            .config
            .ok_or(wasm_direct_core::error::ErrorKind::NotFound)?;
        let root = storage::owner_root(subject)?;
        let journal = Journal::open(fs, subject).await?;
        let mut this = Self {
            fs,
            subject: subject.into(),
            root,
            identity: Identity {
                transport: "discord".into(),
                account: String::new(),
            },
            journal,
            credential,
            intents,
            api,
            gateway: String::new(),
            ca_pem,
            rest: Lock::new(0),
            sending: Lock::new(()),
            receiving: Lock::new(()),
            changed: Signal::default(),
            stopped: Cell::new(false),
            running: Cell::new(false),
            connected: Cell::new(false),
            serving: Cell::new(false),
            responding: Cell::new(false),
        };
        let user = this.api("GET", "/users/@me", None).await?;
        let account = field(&user, "id")?;
        snowflake(account)?;
        if config.contact("discord", account).is_none() {
            bail!(
                PermissionDenied,
                "Discord account is absent from the owner's contacts"
            );
        }
        this.identity.account = account.into();
        this.root =
            format!("{}/discord/{}", this.root, digest(account.as_bytes()));
        let gateway = this.api("GET", "/gateway", None).await?;
        this.gateway = gateway_url(field(&gateway, "url")?)?;
        Ok(this)
    }

    fn transport(&self) -> String {
        format!("discord:{}", self.identity.account)
    }

    async fn api(
        &self,
        method: &str,
        route: &str,
        body: Option<&Value>,
    ) -> Result<Value> {
        let bytes = body
            .map(serde_json::to_vec)
            .transpose()?
            .unwrap_or_default();
        self.request(method, route, "application/json", &bytes)
            .await
    }

    async fn request(
        &self,
        method: &str,
        route: &str,
        content_type: &str,
        body: &[u8],
    ) -> Result<Value> {
        self.request_confirmed(method, route, content_type, body)
            .await
            .map_err(|failure| failure.error)
    }

    async fn request_confirmed(
        &self,
        method: &str,
        route: &str,
        content_type: &str,
        body: &[u8],
    ) -> core::result::Result<Value, HttpFailure> {
        let mut next = self.rest.lock().await;
        let url = format!("{}{route}", self.api);
        for _ in 0..4 {
            let delay = next.saturating_sub(network::now_ms().await?);
            if delay != 0 {
                builtins::time::sleep(Duration::from_millis(delay)).await?;
            }
            let response = network::exchange(
                HttpRequest {
                    method,
                    url: &url,
                    headers: &[
                        ("Authorization", &self.credential),
                        ("User-Agent", "modec wasm-direct transport"),
                        ("Content-Type", content_type),
                    ],
                    body,
                },
                RESPONSE_LIMIT,
                &self.ca_pem,
            )
            .await?;
            if response.status == 429 {
                let value: Value = serde_json::from_slice(&response.body)?;
                let seconds = value["retry_after"]
                    .as_f64()
                    .ok_or(ErrorKind::InvalidData)?;
                if !seconds.is_finite() || !(0.0..=86400.0).contains(&seconds) {
                    return Err(error!(
                        InvalidData,
                        "Discord rate limit interval is invalid"
                    )
                    .into());
                }
                *next = network::now_ms()
                    .await?
                    .saturating_add((seconds * 1000.0) as u64 + 1);
                continue;
            }
            if !(200..300).contains(&response.status) {
                return Err(HttpFailure {
                    error: error!(
                        ConnectionRefused,
                        "Discord HTTP status {}", response.status
                    ),
                    rejected: matches!(
                        response.status,
                        400 | 401 | 403 | 404 | 405 | 413 | 415 | 429
                    ),
                });
            }
            if response.headers.iter().any(|(name, value)| {
                name.eq_ignore_ascii_case("x-ratelimit-remaining")
                    && value == "0"
            }) && let Some(seconds) = response
                .headers
                .iter()
                .find(|(name, _)| {
                    name.eq_ignore_ascii_case("x-ratelimit-reset-after")
                })
                .and_then(|(_, value)| value.parse::<f64>().ok())
                && seconds.is_finite()
                && (0.0..=86400.0).contains(&seconds)
            {
                *next = network::now_ms()
                    .await?
                    .saturating_add((seconds * 1000.0) as u64 + 1);
            }
            return serde_json::from_slice(&response.body).map_err(Into::into);
        }
        Err(HttpFailure {
            error: error!(WouldBlock, "Discord rate limit retries exhausted"),
            rejected: true,
        })
    }

    fn validate_request(&self, request: &Request) -> Result<()> {
        if request.transport != self.identity.transport
            || request.account != self.identity.account
        {
            bail!(PermissionDenied, "request belongs to another channel");
        }
        snowflake(&request.conversation)?;
        snowflake(&request.message_id)?;
        snowflake(&request.sender)?;
        Ok(())
    }

    /// Preserve owner-reply suppression before and after model routing.
    pub async fn owner_answered(&self, request: &Request) -> Result<bool> {
        self.validate_request(request)?;
        let messages = self
            .api(
                "GET",
                &format!(
                    "/channels/{}/messages?after={}&limit=100",
                    request.conversation, request.message_id
                ),
                None,
            )
            .await?;
        for message in messages.as_array().ok_or(ErrorKind::InvalidData)? {
            if message["author"]["id"] != self.identity.account {
                continue;
            }
            let id = field(message, "id")?;
            let text = message["content"].as_str().unwrap_or("");
            if snowflake(id)? <= snowflake(&request.message_id)?
                || self.journal.delivered_message(request, id, text).await?
            {
                continue;
            }
            self.journal.receive(request).await?;
            self.journal.finish(request, &Outcome::Silent).await?;
            self.journal.event(request,json!({"owner_reply":id,"delivered":false,"suppressed":true})).await?;
            self.journal
                .settle(&request.id(), QueueStatus::Silent)
                .await?;
            return Ok(true);
        }
        Ok(false)
    }

    pub async fn remember_conversation(
        &self,
        request: &Request,
        turns: u64,
        assistant_identity: Option<&Value>,
    ) -> Result<()> {
        self.validate_request(request)?;
        self.restore_content(request).await?;
        let limit = turns.saturating_mul(2).clamp(1, 100);
        let messages = self
            .api(
                "GET",
                &format!(
                    "/channels/{}/messages?before={}&limit={limit}",
                    request.conversation, request.message_id
                ),
                None,
            )
            .await?;
        let mut history = Vec::new();
        for message in messages
            .as_array()
            .ok_or(ErrorKind::InvalidData)?
            .iter()
            .rev()
        {
            let sender = field(&message["author"], "id")?;
            if sender != request.sender && sender != request.account {
                continue;
            }
            let id = field(message, "id")?;
            if snowflake(id)? >= snowflake(&request.message_id)? {
                continue;
            }
            let text = message["content"].as_str().unwrap_or("");
            let own = sender == request.account;
            let content = if own
                && self.journal.delivered_message(request, id, text).await?
            {
                json!({"speaker":"assistant","text":text,"identity":assistant_identity})
            } else {
                json!({"speaker":if own {"owner"} else {"sender"},"text":text,
                "attachments":message["attachments"],"contents_read":false})
            };
            history.push(json!({"role":if own {"assistant"} else {"user"},"content":content.to_string()}));
        }
        self.journal.remember_conversation(request, &history).await
    }

    /// Recover a legacy message from its authenticated provider record.
    /// The original request, result and delivery receipt remain unchanged.
    pub async fn restore_content(&self, request: &Request) -> Result<Content> {
        self.validate_request(request)?;
        let record = self
            .journal
            .record(&request.id())
            .await?
            .ok_or(ErrorKind::NotFound)?;
        if record.request != *request || request.result_schema.is_some() {
            bail!(InvalidData, "journal request differs from the message");
        }
        if let Some(content) = record.content {
            return Ok(content);
        }

        // Read
        let message = self
            .api(
                "GET",
                &format!(
                    "/channels/{}/messages/{}",
                    request.conversation, request.message_id
                ),
                None,
            )
            .await?;
        if field(&message, "id")? != request.message_id
            || field(&message, "channel_id")? != request.conversation
            || field(&message["author"], "id")? != request.sender
        {
            bail!(
                PermissionDenied,
                "provider message identity differs from the journal"
            );
        }
        let text = field(&message, "content")?;
        let files = message["attachments"]
            .as_array()
            .ok_or(ErrorKind::InvalidData)?;
        if files.is_empty() {
            if request.text != text {
                bail!(InvalidData, "provider message changed after receipt");
            }
        } else {
            // Old Discord requests appended this exact envelope to sender text.
            // Signed CDN URLs may change; attachment identities must not.
            let suffix = request
                .text
                .strip_prefix(text)
                .and_then(|rest| rest.strip_prefix('\n'))
                .ok_or(ErrorKind::InvalidData)?;
            let metadata: Value = serde_json::from_str(suffix)?;
            let original = metadata["attachments"]
                .as_array()
                .ok_or(ErrorKind::InvalidData)?;
            if metadata.as_object().is_none_or(|value| value.len() != 2)
                || metadata["contents_read"] != false
                || original.len() != files.len()
            {
                bail!(
                    InvalidData,
                    "legacy attachment envelope differs from the provider"
                );
            }
            for (before, after) in original.iter().zip(files) {
                snowflake(field(after, "id")?)?;
                if ["id", "filename", "size", "content_type"]
                    .iter()
                    .any(|key| before[*key] != after[*key])
                {
                    bail!(
                        InvalidData,
                        "provider attachment changed after receipt"
                    );
                }
            }
        }

        // Publish the verified presentation beside the unmodified request.
        let content = Content {
            text: text.into(),
            files: self.attachments(&message).await?,
        };
        self.journal.describe(request, &content).await?;
        Ok(content)
    }

    /// Import a response attachment into this owner's immutable object store.
    pub async fn store_file(
        &self,
        name: &str,
        media_type: &str,
        bytes: &[u8],
    ) -> Result<File> {
        filename(name)?;
        if bytes.len() > FILE_LIMIT
            || media_type.is_empty()
            || !media_type.is_ascii()
            || media_type.chars().any(char::is_control)
        {
            bail!(InvalidInput, "attachment type or size is invalid");
        }
        let object = format!("{}/objects/{}", self.root, digest(bytes));
        for _ in 0..32 {
            let inserted = match self.fs.write_if(&object, bytes, None).await {
                Ok(value) => !value.is_null(),
                Err(error) if storage::retry(&error) => false,
                Err(error) => return Err(error),
            };
            if !inserted {
                // A failed absent-name condition can mean another attachment
                // already published these bytes. Verify before reusing it.
                match self.fs.read(&object).await {
                    Ok(stored) if stored == bytes => {}
                    Ok(_) => bail!(
                        AlreadyExists,
                        "attachment object has different contents"
                    ),
                    Err(error)
                        if *error.kind() == ErrorKind::NotFound
                            || storage::retry(&error) =>
                    {
                        continue;
                    }
                    Err(error) => return Err(error),
                }
            }
            self.fs.flush().await?;
            return Ok(File {
                name: name.into(),
                media_type: media_type.into(),
                bytes: bytes.len() as u64,
                object,
            });
        }
        bail!(ResourceBusy, "attachment publication did not settle")
    }

    async fn attachments(&self, data: &Value) -> Result<Vec<File>> {
        let mut files = Vec::new();
        let mut total = 0_u64;
        for attachment in data["attachments"].as_array().into_iter().flatten() {
            let name = field(attachment, "filename")?;
            filename(name)?;
            let size =
                attachment["size"].as_u64().ok_or(ErrorKind::InvalidData)?;
            total = total.checked_add(size).ok_or(ErrorKind::InvalidData)?;
            if total > FILE_LIMIT as u64 || files.len() >= 10 {
                bail!(
                    InvalidData,
                    "Discord attachments exceed the channel allowance"
                );
            }
            let url = field(attachment, "url")?;
            attachment_url(url)?;
            // CDN requests never carry account credentials or follow redirects.
            let response = network::exchange(
                HttpRequest {
                    method: "GET",
                    url,
                    headers: &[],
                    body: &[],
                },
                FILE_LIMIT,
                &self.ca_pem,
            )
            .await?;
            if response.status != 200 || response.body.len() as u64 != size {
                bail!(
                    InvalidData,
                    "Discord attachment was not received completely"
                );
            }
            files.push(
                self.store_file(
                    name,
                    attachment["content_type"]
                        .as_str()
                        .unwrap_or("application/octet-stream"),
                    &response.body,
                )
                .await?,
            );
        }
        Ok(files)
    }

    async fn message(
        &self,
        data: &Value,
        roles: &mut BTreeMap<String, Vec<String>>,
    ) -> Result<()> {
        if data["author"]["id"] == self.identity.account
            || data["author"]["bot"] == true
            || !data["webhook_id"].is_null()
        {
            return Ok(());
        }
        let mut addressed = data["guild_id"].is_null()
            || data["mention_everyone"] == true
            || data["mentions"].as_array().is_some_and(|items| {
                items.iter().any(|v| v["id"] == self.identity.account)
            });
        if !addressed
            && data["mention_roles"]
                .as_array()
                .is_some_and(|items| !items.is_empty())
        {
            let guild = field(data, "guild_id")?;
            snowflake(guild)?;
            if !roles.contains_key(guild) {
                let member = self
                    .api(
                        "GET",
                        &format!(
                            "/guilds/{guild}/members/{}",
                            self.identity.account
                        ),
                        None,
                    )
                    .await?;
                let owned = member["roles"]
                    .as_array()
                    .ok_or(ErrorKind::InvalidData)?
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(String::from)
                            .ok_or_else(|| ErrorKind::InvalidData.into())
                    })
                    .collect::<Result<Vec<_>>>()?;
                roles.insert(guild.into(), owned);
            }
            addressed = data["mention_roles"].as_array().is_some_and(|items| {
                items
                    .iter()
                    .any(|v| roles[guild].iter().any(|role| v == role))
            });
        }
        if !addressed {
            return Ok(());
        }
        let text = data["content"].as_str().unwrap_or("");
        let attachments =
            data["attachments"].as_array().filter(|v| !v.is_empty());
        if text.is_empty() && attachments.is_none() {
            return Ok(());
        }
        let request = Request {
            transport: self.identity.transport.clone(),
            account: self.identity.account.clone(),
            sender: field(&data["author"], "id")?.into(),
            conversation: field(data, "channel_id")?.into(),
            message_id: field(data, "id")?.into(),
            text: if let Some(attachments) = attachments {
                format!(
                    "{text}\n{}",
                    json!({"attachments":attachments,"contents_read":false})
                )
            } else {
                text.into()
            },
            result_schema: None,
            read_only: false,
        };
        self.validate_request(&request)?;
        let id = request.id();
        let attachments = data["attachments"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|file| {
                json!([
                    file["id"],
                    file["filename"],
                    file["size"],
                    file["content_type"]
                ])
            })
            .collect::<Vec<_>>();
        let fingerprint = digest(&serde_json::to_vec(&(text, attachments))?);
        let path = format!("{}/inbox/{id}.json", self.root);
        if let Some(previous) = storage::read::<Inbox>(self.fs, &path).await?.0
        {
            // A replay can refresh signed CDN URLs. Keep the original request.
            if previous.incoming.request.message_id != request.message_id
                || previous.incoming.request.caller_key()
                    != request.caller_key()
                || previous.fingerprint != fingerprint
            {
                bail!(AlreadyExists, "Discord inbox identity collision");
            }
            self.journal
                .describe(
                    &previous.incoming.request,
                    &Content {
                        text: text.into(),
                        files: previous.incoming.files.clone(),
                    },
                )
                .await?;
            self.journal
                .incoming(&self.transport(), &id, &previous.incoming.request)
                .await?;
            self.changed.notify();
            return Ok(());
        }
        let incoming = Incoming {
            id: id.clone(),
            files: self.attachments(data).await?,
            request,
        };
        let content = Content {
            text: text.into(),
            files: incoming.files.clone(),
        };
        storage::write(
            self.fs,
            &path,
            &Inbox {
                incoming: incoming.clone(),
                content: Some(content.clone()),
                acknowledged: false,
                fingerprint,
            },
            None,
        )
        .await?;
        self.journal.describe(&incoming.request, &content).await?;
        self.journal
            .incoming(&self.transport(), &id, &incoming.request)
            .await?;
        self.changed.notify();
        Ok(())
    }

    pub fn stop(&self) {
        self.stopped.set(true);
        self.changed.notify();
    }

    async fn stopped(&self) {
        while !self.stopped.get() {
            let generation = self.changed.generation();
            if self.stopped.get() {
                break;
            }
            self.changed.changed(generation).await;
        }
    }

    /// Reconnect with backoff while the owning service keeps this future alive.
    /// Inbox consumers run alongside it through the shared Channel trait.
    pub async fn run(&self) -> Result<()> {
        if self.serving.replace(true) {
            bail!(ResourceBusy, "Discord service already runs");
        }
        struct Serving<'a>(&'a Cell<bool>);
        impl Drop for Serving<'_> {
            fn drop(&mut self) {
                self.0.set(false);
            }
        }
        let _serving = Serving(&self.serving);
        let mut failures = 0_u32;
        loop {
            match self.session().await {
                Ok(SessionEnd::Stopped) => return Ok(()),
                Ok(_) => failures = 0,
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::PermissionDenied | ErrorKind::InvalidInput
                    ) =>
                {
                    return Err(error);
                }
                Err(_) => failures = failures.saturating_add(1),
            }
            let delay = Duration::from_secs((1_u64 << failures.min(5)).max(5));
            let sleep = pin!(builtins::time::sleep(delay));
            let stopped = pin!(self.stopped());
            match select(sleep, stopped).await {
                Either::Left((result, _)) => result?,
                Either::Right(_) => return Ok(()),
            }
        }
    }

    /// Run one gateway connection, retaining durable resume state for the next.
    pub async fn session(&self) -> Result<SessionEnd> {
        self.connection(false).await
    }

    /// Authenticate a fresh gateway session and receive its heartbeat ACK.
    /// Do not consume messages or change the service's durable resume cursor.
    pub async fn probe(&self) -> Result<()> {
        match self.connection(true).await? {
            SessionEnd::Probed => Ok(()),
            _ => bail!(
                ConnectionAborted,
                "Gateway probe ended before its heartbeat acknowledgment"
            ),
        }
    }

    async fn connection(&self, probe: bool) -> Result<SessionEnd> {
        if self.running.replace(true) {
            bail!(ResourceBusy, "Discord gateway already runs");
        }
        struct Running<'a> {
            running: &'a Cell<bool>,
            connected: &'a Cell<bool>,
        }
        impl Drop for Running<'_> {
            fn drop(&mut self) {
                self.running.set(false);
                self.connected.set(false);
            }
        }
        let _running = Running {
            running: &self.running,
            connected: &self.connected,
        };
        if self.stopped.get() {
            return Ok(SessionEnd::Stopped);
        }
        let path = format!("{}/resume.json", self.root);
        let (resume, mut key) = if probe {
            (None, None)
        } else {
            storage::read::<Resume>(self.fs, &path).await?
        };
        let mut resume = resume.unwrap_or_default();
        let url = match &resume.url {
            Some(url) => gateway_url(url)?,
            None => self.gateway.clone(),
        };
        let credentials = wasm_direct_tls::Credentials {
            ca_pem: &self.ca_pem,
            client_cert_pem: &[],
            client_key_pem: &[],
        };
        let mut client =
            Client::connect_with_credentials(&url, Some(&credentials)).await?;
        let result = self
            .exchange(&mut client, &mut resume, &mut key, &path, probe)
            .await;
        self.connected.set(false);
        let closed = client.close().await;
        match result {
            Ok(answer) => {
                closed?;
                Ok(answer)
            }
            Err(error) => Err(error),
        }
    }

    async fn exchange(
        &self,
        client: &mut Client,
        resume: &mut Resume,
        key: &mut Option<String>,
        path: &str,
        probe: bool,
    ) -> Result<SessionEnd> {
        let (mut receiver, sender) = client.split();
        let hello = bounded(15, receiver.recv_limit(RESPONSE_LIMIT))
            .await?
            .ok_or(ErrorKind::UnexpectedEof)?;
        if !hello.text {
            bail!(InvalidData, "Discord Hello is not JSON");
        }
        let hello: Value = serde_json::from_slice(&hello.bytes)?;
        let interval = hello["d"]["heartbeat_interval"]
            .as_u64()
            .ok_or(ErrorKind::InvalidData)?;
        if hello["op"] != 10 || !(50..=300_000).contains(&interval) {
            bail!(InvalidData, "Discord Hello interval is invalid");
        }
        let sequence = Cell::new(resume.sequence);
        let acknowledged = Cell::new(true);
        let token = self
            .credential
            .strip_prefix("Bot ")
            .unwrap_or(&self.credential);
        let identify = if let (Some(session), Some(seq)) =
            (&resume.session, resume.sequence)
        {
            json!({"op":6,"d":{"token":token,"session_id":session,"seq":seq}})
        } else {
            let mut value = json!({"op":2,"d":{"token":token,"properties":{
                "os":"wasm-direct","browser":"modec","device":"modec"},"compress":false}});
            if let Some(intents) = self.intents {
                value["d"]["intents"] = intents.into();
            }
            value
        };
        send_json(sender, &identify).await?;
        let mut random = [0; 8];
        builtins::clock::fill_random(&mut random).await?;
        let first = u64::from_le_bytes(random) % interval;
        let heartbeat = pin!(async {
            builtins::time::sleep(Duration::from_millis(first)).await?;
            loop {
                if !acknowledged.replace(false) {
                    bail!(TimedOut, "Discord heartbeat was not acknowledged");
                }
                send_json(sender, &json!({"op":1,"d":sequence.get()})).await?;
                builtins::time::sleep(Duration::from_millis(interval)).await?;
            }
            #[allow(unreachable_code)]
            Ok::<SessionEnd, wasm_direct_core::error::Error>(SessionEnd::Closed)
        });
        let receive = pin!(async {
            let mut roles = BTreeMap::new();
            let mut ready = false;
            while let Some(message) =
                receiver.recv_limit(RESPONSE_LIMIT).await?
            {
                if !message.text {
                    bail!(InvalidData, "Discord dispatch is not JSON");
                }
                let event: Value = serde_json::from_slice(&message.bytes)?;
                match event["op"].as_u64() {
                    Some(11) => {
                        let pending = !acknowledged.replace(true);
                        if probe && ready && pending {
                            return Ok(SessionEnd::Probed);
                        }
                    }
                    Some(1) => {
                        if probe {
                            acknowledged.set(false);
                        }
                        send_json(sender, &json!({"op":1,"d":sequence.get()}))
                            .await?;
                    }
                    Some(7) => return Ok(SessionEnd::Reconnect),
                    Some(9) => {
                        if event["d"] != true && !probe {
                            *resume = Resume::default();
                            storage::write(
                                self.fs,
                                path,
                                resume,
                                key.as_deref(),
                            )
                            .await?;
                        }
                        return Ok(SessionEnd::Invalidated);
                    }
                    Some(0) => {
                        let next = event["s"]
                            .as_u64()
                            .ok_or(ErrorKind::InvalidData)?;
                        let data = &event["d"];
                        match event["t"].as_str().and_then(Event::of) {
                            Some(Event::Ready) => {
                                if data["user"]["id"] != self.identity.account {
                                    bail!(
                                        PermissionDenied,
                                        "gateway account changed"
                                    );
                                }
                                let url = field(data, "resume_gateway_url")?;
                                gateway_url(url)?;
                                let session = field(data, "session_id")?;
                                if session.is_empty() || session.len() > 256 {
                                    bail!(
                                        InvalidData,
                                        "Discord session identity is invalid"
                                    );
                                }
                                resume.session = Some(session.into());
                                resume.url = Some(url.into());
                                ready = true;
                            }
                            Some(Event::Resumed) if !probe => ready = true,
                            Some(Event::Resumed) => bail!(
                                InvalidData,
                                "Gateway resumed a fresh probe"
                            ),
                            _ if !ready => bail!(
                                InvalidData,
                                "Discord dispatched before session identity"
                            ),
                            Some(Event::MessageCreate) if !probe => {
                                self.message(data, &mut roles).await?
                            }
                            Some(Event::GuildMemberUpdate)
                                if data["user"]["id"]
                                    == self.identity.account =>
                            {
                                if let Some(guild) = data["guild_id"].as_str() {
                                    roles.remove(guild);
                                }
                            }
                            _ => (),
                        }
                        resume.sequence = Some(next);
                        if !probe {
                            storage::write(
                                self.fs,
                                path,
                                resume,
                                key.as_deref(),
                            )
                            .await?;
                            *key =
                                storage::read::<Resume>(self.fs, path).await?.1;
                        }
                        sequence.set(Some(next));
                        self.connected.set(ready);
                    }
                    _ => {
                        bail!(InvalidData, "Discord gateway opcode is invalid")
                    }
                }
            }
            Ok(SessionEnd::Closed)
        });
        let session = pin!(async {
            match select(receive, heartbeat).await {
                Either::Left((answer, _)) | Either::Right((answer, _)) => {
                    answer
                }
            }
        });
        let stopped = pin!(self.stopped());
        match select(session, stopped).await {
            Either::Left((answer, _)) => answer,
            Either::Right(_) => Ok(SessionEnd::Stopped),
        }
    }

    async fn body(
        &self,
        message: &Outgoing,
        nonce: &str,
    ) -> Result<(String, Vec<u8>)> {
        if message.text.encode_utf16().count() > 2000
            || message.files.len() > 10
            || (message.text.is_empty() && message.files.is_empty())
        {
            bail!(InvalidInput, "Discord message exceeds its channel limits");
        }
        let mut payload = json!({"content":message.text,"nonce":nonce,"enforce_nonce":true,"allowed_mentions":{"parse":[]}});
        if message.files.is_empty() {
            return Ok((
                "application/json".into(),
                serde_json::to_vec(&payload)?,
            ));
        }
        let mut parts = Vec::new();
        let mut descriptions = Vec::new();
        let mut total = 0_u64;
        for (index, file) in message.files.iter().enumerate() {
            filename(&file.name)?;
            if file.media_type.chars().any(char::is_control)
                || !file.media_type.is_ascii()
                || !file.object.starts_with(&format!("{}/objects/", self.root))
                || file
                    .object
                    .split('/')
                    .any(|part| part.is_empty() || matches!(part, "." | ".."))
            {
                bail!(
                    PermissionDenied,
                    "attachment is outside this channel's object store"
                );
            }
            total = total
                .checked_add(file.bytes)
                .ok_or(ErrorKind::InvalidInput)?;
            if total > FILE_LIMIT as u64 {
                bail!(InvalidInput, "Discord attachment allowance exceeded");
            }
            let bytes = self.fs.read(&file.object).await?;
            if bytes.len() as u64 != file.bytes
                || file.object
                    != format!("{}/objects/{}", self.root, digest(&bytes))
            {
                bail!(InvalidData, "attachment size changed");
            }
            descriptions.push(json!({"id":index,"filename":file.name}));
            parts.push(bytes);
        }
        payload["attachments"] = descriptions.into();
        let mut random = [0; 24];
        builtins::clock::fill_random(&mut random).await?;
        let boundary = format!("modec-{}", wasm_direct_fs::hex(&random));
        let mut body = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"payload_json\"\r\nContent-Type: application/json\r\n\r\n{payload}\r\n").into_bytes();
        for (index, (file, bytes)) in
            message.files.iter().zip(parts).enumerate()
        {
            body.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"files[{index}]\"; filename=\"{}\"\r\nContent-Type: {}\r\n\r\n",file.name,file.media_type).as_bytes());
            body.extend_from_slice(&bytes);
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        Ok((format!("multipart/form-data; boundary={boundary}"), body))
    }

    fn receipt(
        &self,
        value: &Value,
        message: &Outgoing,
        nonce: &str,
    ) -> Result<Receipt> {
        let id = field(value, "id")?;
        snowflake(id)?;
        if value["channel_id"] != message.conversation
            || value["content"] != message.text
            || value["author"]["id"] != self.identity.account
            || value["nonce"]
                .as_str()
                .map(String::from)
                .or_else(|| value["nonce"].as_u64().map(|v| v.to_string()))
                .as_deref()
                != Some(nonce)
        {
            bail!(InvalidData, "Discord did not confirm this message");
        }
        let mut expected = message
            .files
            .iter()
            .map(|file| (file.name.as_str(), file.bytes))
            .collect::<Vec<_>>();
        let mut received = Vec::new();
        for file in value["attachments"].as_array().into_iter().flatten() {
            snowflake(field(file, "id")?)?;
            received.push((
                field(file, "filename")?,
                file["size"].as_u64().ok_or(ErrorKind::InvalidData)?,
            ));
        }
        expected.sort_unstable();
        received.sort_unstable();
        if expected != received {
            bail!(InvalidData, "Discord did not confirm the attachments");
        }
        let receipt = Receipt {
            transport: self.identity.transport.clone(),
            account: self.identity.account.clone(),
            message_id: id.into(),
            conversation: message.conversation.clone(),
            details: BTreeMap::from([
                ("nonce".into(), nonce.into()),
                ("channel_id".into(), message.conversation.clone().into()),
            ]),
        };
        receipt.validate(&self.identity)?;
        Ok(receipt)
    }

    async fn reconcile(&self, dispatch: &Dispatch) -> Result<Receipt> {
        let mut before = None::<String>;
        for _ in 0..100 {
            let route = format!(
                "/channels/{}/messages?limit=100{}",
                dispatch.message.conversation,
                before
                    .as_ref()
                    .map(|v| format!("&before={v}"))
                    .unwrap_or_default()
            );
            let messages = self.api("GET", &route, None).await?;
            let messages = messages.as_array().ok_or(ErrorKind::InvalidData)?;
            if messages.is_empty() {
                break;
            }
            for message in messages {
                if let Ok(receipt) =
                    self.receipt(message, &dispatch.message, &dispatch.nonce)
                {
                    return Ok(receipt);
                }
            }
            let oldest = messages
                .iter()
                .map(|v| field(v, "id").and_then(snowflake))
                .collect::<Result<Vec<_>>>()?
                .into_iter()
                .min()
                .ok_or(ErrorKind::InvalidData)?;
            if oldest <= snowflake(&dispatch.nonce)? {
                break;
            }
            let next = oldest.to_string();
            if before.as_ref() == Some(&next) {
                break;
            }
            before = Some(next);
        }
        bail!(
            WouldBlock,
            "Discord delivery has no confirmed receipt; the message was not repeated"
        )
    }
}

async fn send_json(sender: Sender<'_>, value: &Value) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > 4096 {
        bail!(InvalidInput, "Discord gateway payload exceeds 4096 bytes");
    }
    sender.send(true, &bytes).await
}

impl Channel for Discord {
    fn identity(&self) -> &Identity {
        &self.identity
    }

    async fn capabilities(&self) -> Result<Capabilities> {
        Ok(Capabilities {
            text: true,
            voice: false,
            files: true,
            maximum_bytes: FILE_LIMIT as u64,
        })
    }

    async fn receive(&self) -> Result<Incoming> {
        let _receive = self.receiving.lock().await;
        loop {
            let generation = self.changed.generation();
            let directory = format!("{}/inbox", self.root);
            let names = match self.fs.names(&directory).await {
                Ok(names) => names,
                Err(error) if *error.kind() == ErrorKind::NotFound => {
                    Vec::new()
                }
                Err(error) => return Err(error),
            };
            let mut incoming = Vec::new();
            for name in names {
                if let Some(row) = storage::read::<Inbox>(
                    self.fs,
                    &format!("{directory}/{name}"),
                )
                .await?
                .0 && !row.acknowledged
                {
                    incoming.push((row.incoming, row.content));
                }
            }
            incoming.sort_by(|a, b| {
                snowflake(&a.0.request.message_id).unwrap_or_default().cmp(
                    &snowflake(&b.0.request.message_id).unwrap_or_default(),
                )
            });
            if let Some((incoming, content)) = incoming.into_iter().next() {
                self.validate_request(&incoming.request)?;
                if incoming.id != incoming.request.id() {
                    bail!(InvalidData, "Discord inbox identity changed");
                }
                if let Some(content) = content {
                    self.journal.describe(&incoming.request, &content).await?;
                }
                self.journal
                    .incoming(
                        &self.transport(),
                        &incoming.id,
                        &incoming.request,
                    )
                    .await?;
                return Ok(incoming);
            }
            if self.stopped.get() {
                bail!(BrokenPipe, "Discord channel is stopped");
            }
            self.changed.changed(generation).await;
        }
    }

    async fn acknowledge(&self, incoming: &Incoming) -> Result<()> {
        self.validate_request(&incoming.request)?;
        if incoming.id != incoming.request.id() {
            bail!(InvalidInput, "Discord incoming identity changed");
        }
        let path = format!("{}/inbox/{}.json", self.root, incoming.id);
        let (row, key) = storage::read::<Inbox>(self.fs, &path).await?;
        let mut row = row.ok_or(ErrorKind::NotFound)?;
        if row.incoming != *incoming {
            bail!(AlreadyExists, "Discord incoming contents changed");
        }
        let record = self
            .journal
            .record(&incoming.id)
            .await?
            .ok_or(ErrorKind::NotFound)?;
        if record.request != incoming.request || record.queue.is_none() {
            bail!(InvalidData, "Discord request is not durable");
        }
        if !row.acknowledged {
            row.acknowledged = true;
            storage::write(self.fs, &path, &row, key.as_deref()).await?;
        }
        Ok(())
    }

    async fn send(&self, message: &Outgoing) -> Result<Receipt> {
        let _sending = self.sending.lock().await;
        let record = self
            .journal
            .record(&message.request_id)
            .await?
            .ok_or(ErrorKind::NotFound)?;
        let request = &record.request;
        self.validate_request(request)?;
        if request.read_only
            || message.recipient != request.sender
            || message.conversation != request.conversation
            || !matches!(&record.outcome,Some(Outcome::Completed {text,..}) if text == &message.text)
        {
            bail!(
                PermissionDenied,
                "Discord output does not match the authorized response"
            );
        }
        let path = format!("{}/outbox/{}.json", self.root, message.request_id);
        let (previous, key) = storage::read::<Dispatch>(self.fs, &path).await?;
        let (mut dispatch, key) = if let Some(previous) = previous {
            if previous.message != *message
                || previous.nonce != request.message_id
            {
                bail!(AlreadyExists, "Discord delivery contents changed");
            }
            (previous, key)
        } else {
            if let Some(delivery) = &record.delivery {
                // The SQLite importer retains the original Discord receipt.
                // Reconstruct the shared trait value without changing history.
                if delivery.text != message.text
                    || !message.files.is_empty()
                    || delivery.receipt["transport"] != "discord"
                    || delivery.receipt["channel_id"] != request.conversation
                {
                    bail!(
                        AlreadyExists,
                        "Discord request already has a different receipt"
                    );
                }
                let id = field(&delivery.receipt, "message_id")?;
                snowflake(id)?;
                let receipt = Receipt {
                    transport: self.identity.transport.clone(),
                    account: self.identity.account.clone(),
                    message_id: id.into(),
                    conversation: request.conversation.clone(),
                    details: BTreeMap::from([(
                        "channel_id".into(),
                        request.conversation.clone().into(),
                    )]),
                };
                if record
                    .queue
                    .as_ref()
                    .is_some_and(|queue| queue.status == QueueStatus::Pending)
                {
                    self.journal.dequeue(&message.request_id).await?;
                }
                return Ok(receipt);
            }
            if !record.started
                || !record.queue.as_ref().is_some_and(|queue| {
                    queue.transport == self.transport()
                        && queue.status == QueueStatus::Pending
                })
            {
                bail!(
                    InvalidInput,
                    "Discord response has no active durable request"
                );
            }
            if self.owner_answered(request).await? {
                bail!(Interrupted, "the owner answered this request");
            }
            let nonce = request.message_id.clone();
            let (content_type, body) = self.body(message, &nonce).await?;
            let dispatch = Dispatch {
                message: message.clone(),
                nonce,
                receipt: None,
            };
            storage::write(self.fs, &path, &dispatch, None).await?;
            let key = storage::read::<Dispatch>(self.fs, &path).await?.1;
            let value = match self
                .request_confirmed(
                    "POST",
                    &format!("/channels/{}/messages", request.conversation),
                    &content_type,
                    &body,
                )
                .await
            {
                Ok(value) => value,
                Err(failure) => {
                    // A complete rejection permits a later retry. A lost
                    // response or server fault retains the nonce for
                    // reconciliation.
                    if failure.rejected
                        && let Some(key) = key.as_deref()
                    {
                        self.fs.delete_if(&path, key).await?;
                        self.fs.flush().await?;
                    }
                    return Err(failure.error);
                }
            };
            let receipt = self.receipt(&value, message, &dispatch.nonce)?;
            (
                Dispatch {
                    receipt: Some(receipt),
                    ..dispatch
                },
                key,
            )
        };
        if dispatch.receipt.is_none() {
            dispatch.receipt = Some(self.reconcile(&dispatch).await?);
        }
        storage::write(self.fs, &path, &dispatch, key.as_deref()).await?;
        let receipt = dispatch.receipt.ok_or(ErrorKind::InvalidData)?;
        receipt.validate(&self.identity)?;
        snowflake(&receipt.message_id)?;
        if receipt.conversation != message.conversation {
            bail!(
                InvalidData,
                "Discord receipt belongs to another conversation"
            );
        }
        self.journal
            .delivered(request, &message.text, &serde_json::to_value(&receipt)?)
            .await?;
        self.journal.dequeue(&message.request_id).await?;
        Ok(receipt)
    }
}

/// A gateway dispatch the service acts on.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Event {
    Ready,
    Resumed,
    MessageCreate,
    GuildMemberUpdate,
}

impl Event {
    /// The dispatch an event type `name` names.
    fn of(name: &str) -> Option<Self> {
        match name {
            "READY" => Some(Self::Ready),
            "RESUMED" => Some(Self::Resumed),
            "MESSAGE_CREATE" => Some(Self::MessageCreate),
            "GUILD_MEMBER_UPDATE" => Some(Self::GuildMemberUpdate),
            _ => None,
        }
    }
}
