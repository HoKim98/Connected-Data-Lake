//! RFC 8620/8621 mail operations over the existing eDMA HTTPS client.

use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::cell::Cell;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wasm_direct_core::{
    error::{ErrorKind, bail, error},
    future::DynFuture,
    result::Result,
};
use wasm_direct_tls::{Halt, Request};

use crate::{network, sync::Signal};

const CORE: &str = "urn:ietf:params:jmap:core";
/// The method name of a response that reports a method error.
const ERROR: &str = "error";
const MAIL: &str = "urn:ietf:params:jmap:mail";
const SUBMISSION: &str = "urn:ietf:params:jmap:submission";

#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub session: String,
    pub account: Option<String>,
    pub address: String,
    pub maximum_bytes: usize,
}

pub struct Client {
    binding: Binding,
    authorization: String,
    ca_pem: Vec<u8>,
    api: String,
    upload: String,
    download: String,
    pub account: String,
    pub identity: String,
    pub inbox: String,
    pub drafts: String,
    pub sent: String,
    maximum_bytes: usize,
    connected: Cell<bool>,
    stopped: Cell<bool>,
    changed: Signal,
}

pub enum Creation {
    Created(String),
    Rejected(String),
}

/// The type of the mail objects a method reads or writes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    Email,
    EmailSubmission,
}

impl Kind {
    /// The type name of the objects.
    const fn name(self) -> &'static str {
        match self {
            Self::Email => "Email",
            Self::EmailSubmission => "EmailSubmission",
        }
    }
}

pub struct Page {
    pub ids: Vec<String>,
    pub state: String,
}

impl Halt for Client {
    fn halted(&self) -> bool {
        self.stopped.get()
    }

    fn halting(&self) -> DynFuture<'_, ()> {
        Box::pin(async move {
            while !self.stopped.get() {
                let generation = self.changed.generation();
                self.changed.changed(generation).await;
            }
        })
    }
}

pub fn field<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    value[name]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| error!(InvalidData, "mail field {name} is absent"))
}

pub fn list<'a>(value: &'a Value, name: &str) -> Result<&'a [Value]> {
    value[name]
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| error!(InvalidData, "mail field {name} is not a list"))
}

fn https(value: &str) -> Result<()> {
    let rest = value
        .strip_prefix("https://")
        .ok_or_else(|| error!(InvalidInput, "mail endpoint requires HTTPS"))?;
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty()
        || authority.contains(['@', '?', '#', '{', '}'])
        || value.contains(['#', '\\'])
        || value.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        bail!(InvalidInput, "mail endpoint is invalid");
    }
    Ok(())
}

fn encode(value: &str) -> String {
    let mut output = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            output.push(byte as char);
        } else {
            output.push_str(&format!("%{byte:02X}"));
        }
    }
    output
}

fn template(value: &str, fields: &[(&str, &str)]) -> Result<String> {
    let mut output = value.to_string();
    for (key, value) in fields {
        output = output.replace(&format!("{{{key}}}"), &encode(value));
    }
    if output.contains(['{', '}']) {
        bail!(InvalidData, "mail URL template has unknown variables");
    }
    https(&output)?;
    Ok(output)
}

impl Client {
    pub async fn open(binding: Binding, credential: String) -> Result<Self> {
        Self::open_at(binding, credential, Vec::new()).await
    }

    async fn open_at(
        binding: Binding,
        credential: String,
        ca_pem: Vec<u8>,
    ) -> Result<Self> {
        // Validate
        https(&binding.session)?;
        super::mailbox(&binding.address)?;
        if binding.maximum_bytes == 0
            || credential.is_empty()
            || credential.len() > 2048
            || credential.chars().any(char::is_whitespace)
            || credential.chars().any(char::is_control)
        {
            bail!(InvalidInput, "mail credential or allowance is invalid");
        }
        let mut this = Self {
            authorization: format!("Bearer {credential}"),
            maximum_bytes: binding.maximum_bytes,
            binding,
            ca_pem,
            api: String::new(),
            upload: String::new(),
            download: String::new(),
            account: String::new(),
            identity: String::new(),
            inbox: String::new(),
            drafts: String::new(),
            sent: String::new(),
            connected: Cell::new(false),
            stopped: Cell::new(false),
            changed: Signal::default(),
        };

        // Discover
        let bytes = this
            .exchange("GET", &this.binding.session, "application/json", &[])
            .await?;
        let session: Value = serde_json::from_slice(&bytes)?;
        for capability in [CORE, MAIL, SUBMISSION] {
            if !session["capabilities"][capability].is_object() {
                bail!(InvalidData, "mail capability {capability} is absent");
            }
        }
        this.account = this
            .binding
            .account
            .clone()
            .or_else(|| {
                session["primaryAccounts"][MAIL].as_str().map(String::from)
            })
            .ok_or_else(|| error!(InvalidInput, "mail account is required"))?;
        let account = &session["accounts"][&this.account];
        if account["isReadOnly"].as_bool() != Some(false)
            || !account["accountCapabilities"][MAIL].is_object()
            || !account["accountCapabilities"][SUBMISSION].is_object()
        {
            bail!(PermissionDenied, "mail account cannot receive and submit");
        }
        this.api = field(&session, "apiUrl")?.into();
        this.upload = field(&session, "uploadUrl")?.into();
        this.download = field(&session, "downloadUrl")?.into();
        for endpoint in [&this.api, &this.upload, &this.download] {
            https(endpoint)?;
        }
        if let Some(limit) =
            account["accountCapabilities"][MAIL]["maxSizeAttachmentsPerEmail"]
                .as_u64()
        {
            this.maximum_bytes = this
                .maximum_bytes
                .min(usize::try_from(limit).unwrap_or(usize::MAX));
        }

        // Resolve
        let arguments = json!({"accountId":this.account});
        let [identities, mailboxes]: [Value; 2] = if session["capabilities"]
            [CORE]["maxCallsInRequest"]
            .as_u64()
            .unwrap_or(1)
            >= 2
        {
            this.calls(&[
                ("Identity/get", arguments.clone()),
                ("Mailbox/get", arguments),
            ])
            .await?
            .try_into()
            .map_err(|_| ErrorKind::InvalidData)?
        } else {
            [
                this.call("Identity/get", arguments.clone()).await?,
                this.call("Mailbox/get", arguments).await?,
            ]
        };
        let identities = list(&identities, "list")?;
        let identity = identities
            .iter()
            .find(|value| value["email"] == this.binding.address)
            .ok_or_else(|| {
                error!(PermissionDenied, "mail address is not an identity")
            })?;
        this.identity = field(identity, "id")?.into();
        let mailboxes = list(&mailboxes, "list")?;
        for (role, destination) in [
            ("inbox", &mut this.inbox),
            ("drafts", &mut this.drafts),
            ("sent", &mut this.sent),
        ] {
            let mailbox = mailboxes
                .iter()
                .find(|value| value["role"] == role)
                .ok_or_else(|| {
                    error!(NotFound, "mailbox role {role} is absent")
                })?;
            *destination = field(mailbox, "id")?.into();
        }
        Ok(this)
    }

    pub fn address(&self) -> &str {
        &self.binding.address
    }

    pub fn maximum_bytes(&self) -> usize {
        self.maximum_bytes
    }

    pub fn connected(&self) -> bool {
        self.connected.get()
    }

    pub fn stop(&self) {
        self.connected.set(false);
        self.stopped.set(true);
        self.changed.notify();
    }

    async fn exchange(
        &self,
        method: &str,
        url: &str,
        media_type: &str,
        body: &[u8],
    ) -> Result<Vec<u8>> {
        https(url)?;
        let headers = [
            ("Authorization", self.authorization.as_str()),
            ("Content-Type", media_type),
            (
                "Accept",
                if method == "GET" {
                    media_type
                } else {
                    "application/json"
                },
            ),
        ];
        let response = network::exchange_stoppable(
            Request {
                method,
                url,
                headers: &headers,
                body,
            },
            // JSON may escape every content byte; metadata is separate from
            // the caller's decoded message and attachment allowance.
            self.binding
                .maximum_bytes
                .saturating_mul(6)
                .saturating_add(1024 * 1024),
            &self.ca_pem,
            self,
        )
        .await;
        self.connected.set(response.as_ref().is_ok_and(|response| {
            !self.stopped.get() && (200..300).contains(&response.status)
        }));
        let response = response?;
        // A failed POST can already have committed. The durable outbox owns
        // recovery; neither redirects nor transport errors repeat a mutation.
        if !(200..300).contains(&response.status) {
            bail!(Other, "mail HTTP status {}", response.status);
        }
        Ok(response.body)
    }

    pub async fn call(&self, method: &str, arguments: Value) -> Result<Value> {
        self.calls(&[(method, arguments)])
            .await?
            .pop()
            .ok_or_else(|| ErrorKind::InvalidData.into())
    }

    async fn calls(&self, methods: &[(&str, Value)]) -> Result<Vec<Value>> {
        let bytes = serde_json::to_vec(&json!({
            "using":[CORE,MAIL,SUBMISSION],
            "methodCalls":methods.iter().enumerate().map(|(index, (method, arguments))| {
                json!([method, arguments, index.to_string()])
            }).collect::<Vec<_>>(),
        }))?;
        let bytes = self
            .exchange("POST", &self.api, "application/json", &bytes)
            .await?;
        let value: Value = serde_json::from_slice(&bytes)?;
        let responses = list(&value, "methodResponses")?;
        let mut values = Vec::with_capacity(methods.len());
        for (index, (method, _)) in methods.iter().enumerate() {
            let id = index.to_string();
            // EmailSubmission/set may return an implicit Email/set result
            // with the same invocation id; match both id and method.
            let mut matches = responses.iter().filter(|row| {
                row[2] == id && (row[0] == *method || row[0] == ERROR)
            });
            let row = matches.next().ok_or_else(|| {
                error!(InvalidData, "mail response does not match its request")
            })?;
            if matches.next().is_some() {
                bail!(InvalidData, "mail response repeats an invocation");
            }
            if row[0] == ERROR {
                bail!(Other, "mail method error {}", field(&row[1], "type")?);
            }
            if row[1]["accountId"] != self.account {
                bail!(InvalidData, "mail response belongs to another account");
            }
            values.push(row[1].clone());
        }
        Ok(values)
    }

    pub async fn query(
        &self,
        kind: Kind,
        filter: Value,
        position: usize,
        limit: usize,
    ) -> Result<Vec<String>> {
        Ok(self.query_page(kind, filter, position, limit).await?.ids)
    }

    pub async fn query_page(
        &self,
        kind: Kind,
        filter: Value,
        position: usize,
        limit: usize,
    ) -> Result<Page> {
        let mut arguments = json!({
            "accountId":self.account,"filter":filter,
            "position":position,"limit":limit,
        });
        if kind == Kind::Email {
            arguments["sort"] =
                json!([{"property":"receivedAt","isAscending":true}]);
        }
        let value = self
            .call(&format!("{}/query", kind.name()), arguments)
            .await?;
        let ids: Vec<String> = list(&value, "ids")?
            .iter()
            .map(|id| {
                id.as_str()
                    .filter(|id| !id.is_empty())
                    .map(String::from)
                    .ok_or_else(|| ErrorKind::InvalidData.into())
            })
            .collect::<Result<_>>()?;
        if value["position"].as_u64() != Some(position as u64)
            || ids.len() > limit
            || ids
                .iter()
                .collect::<alloc::collections::BTreeSet<_>>()
                .len()
                != ids.len()
        {
            bail!(InvalidData, "mail page differs from its request");
        }
        Ok(Page {
            ids,
            state: field(&value, "queryState")?.into(),
        })
    }

    pub async fn get(&self, kind: Kind, id: &str) -> Result<Value> {
        let mut arguments = json!({"accountId":self.account,"ids":[id]});
        if kind == Kind::Email {
            arguments["properties"] = json!([
                "id",
                "threadId",
                "messageId",
                "references",
                "from",
                "replyTo",
                "to",
                "subject",
                "receivedAt",
                "textBody",
                "htmlBody",
                "bodyValues",
                "attachments",
                "keywords",
                "header:Auto-Submitted:asText",
                "header:List-Id:asText",
                "header:Authentication-Results:asText:all",
            ]);
            arguments["fetchAllBodyValues"] = true.into();
            arguments["maxBodyValueBytes"] = self.binding.maximum_bytes.into();
        }
        let value = self
            .call(&format!("{}/get", kind.name()), arguments)
            .await?;
        let rows = list(&value, "list")?;
        let missing = list(&value, "notFound")?;
        if rows.is_empty() && missing.len() == 1 && missing[0] == id {
            bail!(NotFound, "mail object is absent");
        }
        if rows.len() != 1 || rows[0]["id"] != id || !missing.is_empty() {
            bail!(InvalidData, "mail object differs from its request");
        }
        Ok(rows[0].clone())
    }

    pub async fn create(&self, kind: Kind, value: Value) -> Result<Creation> {
        let mut arguments = json!({
            "accountId":self.account,"create":{"message":value},
        });
        if kind == Kind::EmailSubmission {
            arguments["onSuccessUpdateEmail"] = json!({
                "#message":{
                    "mailboxIds":{self.sent.clone():true},
                    "keywords/$draft":null,
                },
            });
        }
        let result = self
            .call(&format!("{}/set", kind.name()), arguments)
            .await?;
        if !result["notCreated"]["message"].is_null() {
            return Ok(Creation::Rejected(
                field(&result["notCreated"]["message"], "type")?.into(),
            ));
        }
        Ok(Creation::Created(
            field(&result["created"]["message"], "id")?.into(),
        ))
    }

    pub async fn download(
        &self,
        blob: &str,
        name: &str,
        media_type: &str,
        size: usize,
    ) -> Result<Vec<u8>> {
        if size > self.maximum_bytes {
            bail!(InvalidInput, "mail attachment exceeds its allowance");
        }
        let url = template(
            &self.download,
            &[
                ("accountId", &self.account),
                ("blobId", blob),
                ("name", name),
                ("type", media_type),
            ],
        )?;
        let bytes = self.exchange("GET", &url, media_type, &[]).await?;
        if bytes.len() != size {
            bail!(UnexpectedEof, "mail attachment was not received completely");
        }
        Ok(bytes)
    }

    pub async fn upload(
        &self,
        bytes: &[u8],
        media_type: &str,
    ) -> Result<String> {
        if bytes.len() > self.maximum_bytes {
            bail!(InvalidInput, "mail attachment exceeds its allowance");
        }
        let size = bytes.len() as u64;
        let url = template(&self.upload, &[("accountId", &self.account)])?;
        let bytes = self.exchange("POST", &url, media_type, bytes).await?;
        let value: Value = serde_json::from_slice(&bytes)?;
        if value["accountId"] != self.account || value["size"] != size {
            bail!(InvalidData, "mail upload confirmation differs");
        }
        Ok(field(&value, "blobId")?.into())
    }
}
