use alloc::{
    collections::BTreeSet,
    format,
    string::{String, ToString},
    vec::Vec,
};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    futures::{StreamExt, TryStreamExt, stream},
    result::Result,
};
use wasm_direct_fs::Filesystem;

use crate::{
    channel::Content,
    request::{Outcome, Request, digest},
    storage,
};

const PAGE_SIZE: usize = 128;
const ATTEMPTS: usize = 64;

#[derive(Clone)]
pub struct Journal {
    fs: Filesystem,
    root: String,
    // 교시: "물론 동일한 작업을 내가 전화, 문자 등 다른 채널로도 할 수 있어야
    // 한다."
    subject: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Record {
    pub request: Request,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<Content>,
    pub at: String,
    pub started: bool,
    pub outcome: Option<Outcome>,
    pub delivery: Option<Delivery>,
    pub contact: Option<ContactReceipt>,
    pub queue: Option<Queue>,
    pub conversation: Option<Vec<Value>>,
    pub retries: Vec<Retry>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Delivery {
    pub at: String,
    pub text: String,
    pub receipt: Value,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ContactReceipt {
    pub at: String,
    pub receipt: Value,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Queue {
    pub received: String,
    pub transport: String,
    pub status: QueueStatus,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QueueStatus {
    Pending,
    Delivered,
    Silent,
    ContactRequired,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Retry {
    pub sequence: Option<u64>,
    pub at: String,
    pub reason: String,
    pub prior_outcome: Outcome,
    pub status: RetryStatus,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RetryStatus {
    Pending,
    Started,
    Finished,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Activation {
    pub transport: String,
    pub at: String,
    pub baseline: BTreeSet<String>,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Inbox {
    pub transport: String,
    pub id: String,
    pub request: Option<Request>,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Observation {
    pub source: String,
    pub at: String,
    pub value: Value,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Event {
    pub sequence: Option<u64>,
    pub seconds: i64,
    pub request: String,
    pub at: String,
    pub value: Value,
}

impl Record {
    fn new(request: &Request, at: &str) -> Self {
        Self {
            request: request.clone(),
            content: None,
            at: at.into(),
            started: false,
            outcome: None,
            delivery: None,
            contact: None,
            queue: None,
            conversation: None,
            retries: Vec::new(),
        }
    }

    fn validate(&self, request: &Request) -> Result<()> {
        // Validate
        if self.request != *request {
            bail!(AlreadyExists, "request identity names different contents");
        }
        Ok(())
    }
}

impl Journal {
    pub(crate) fn subject(&self) -> &str {
        &self.subject
    }

    pub(crate) fn filesystem(&self) -> Filesystem {
        self.fs
    }

    pub(crate) fn directory(&self) -> &str {
        &self.root
    }

    pub async fn find(fs: Filesystem, subject: &str) -> Result<Option<Self>> {
        let journal = Self::open(fs, subject).await?;
        match fs.names_window(&journal.root, 0, 1).await {
            Ok(_) => Ok(Some(journal)),
            Err(error) if *error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub async fn records(&self) -> Result<Vec<Record>> {
        self.rows(&format!("{}/requests", self.root)).await
    }

    pub async fn open(fs: Filesystem, subject: &str) -> Result<Self> {
        // 교시: "마이그레이션은 모두 일회성으로 실시하고, 코드를 남기지
        // 않는다."
        let root = storage::owner_root(subject)?;
        Ok(Self {
            fs,
            root: format!("{root}/journals/live"),
            subject: subject.into(),
        })
    }

    fn record_path(&self, id: &str) -> Result<String> {
        // Validate
        if id.len() != 64 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            bail!(InvalidInput, "invalid request identifier");
        }
        Ok(format!("{}/requests/{id}.json", self.root))
    }

    async fn change<T>(
        &self,
        request: &Request,
        mut update: impl FnMut(&mut Record) -> Result<(T, bool)>,
    ) -> Result<T> {
        // Validate
        request.validate()?;
        let path = self.record_path(&request.id())?;
        let at = builtins::clock::wall_clock_now().await?.to_string();

        // Publish
        for _ in 0..ATTEMPTS {
            let (record, key) =
                match storage::read::<Record>(self.fs, &path).await {
                    Ok(value) => value,
                    Err(error) if storage::retry(&error) => continue,
                    Err(error) => return Err(error),
                };
            let mut record =
                record.unwrap_or_else(|| Record::new(request, &at));
            record.validate(request)?;
            let (result, changed) = update(&mut record)?;
            if !changed {
                return Ok(result);
            }
            match storage::write(self.fs, &path, &record, key.as_deref()).await
            {
                Ok(()) => return Ok(result),
                Err(error) if storage::retry(&error) => continue,
                Err(error) => return Err(error),
            }
        }
        bail!(WouldBlock, "journal record changed during publication")
    }

    pub async fn record(&self, id: &str) -> Result<Option<Record>> {
        // Read
        let path = self.record_path(id)?;
        Ok(storage::read(self.fs, &path).await?.0)
    }

    /// Keep the verified sender content alongside the engine's request.
    pub async fn describe(
        &self,
        request: &Request,
        content: &Content,
    ) -> Result<()> {
        self.change(request, |record| {
            if let Some(previous) = &record.content {
                if previous != content {
                    bail!(
                        AlreadyExists,
                        "message content differs from its durable record"
                    );
                }
                return Ok(((), false));
            }
            record.content = Some(content.clone());
            Ok(((), true))
        })
        .await
    }

    pub async fn receive(&self, request: &Request) -> Result<bool> {
        let at = builtins::clock::wall_clock_now().await?.to_string();
        self.change(request, |record| {
            if !record.started {
                record.started = true;
                record.at = at.clone();
                return Ok((true, true));
            }
            if record.delivery.is_none()
                && let Some(retry) = record.retries.last_mut()
                && retry.status == RetryStatus::Pending
            {
                retry.status = RetryStatus::Started;
                record.outcome = None;
                return Ok((true, true));
            }
            Ok((false, false))
        })
        .await
    }

    pub async fn retry(&self, id: &str, reason: &str) -> Result<Request> {
        // Validate
        if reason.trim().is_empty() {
            bail!(InvalidInput, "recovery reason is required");
        }
        let request =
            self.record(id).await?.ok_or(ErrorKind::NotFound)?.request;
        let at = builtins::clock::wall_clock_now().await?.to_string();

        // Publish
        self.change(&request, |record| {
            if record.delivery.is_some()
                || !matches!(record.outcome, Some(Outcome::Unable { .. }))
                || record.queue.as_ref().map(|queue| queue.status)
                    != Some(QueueStatus::ContactRequired)
            {
                bail!(
                    InvalidInput,
                    "only an undelivered failed request can resume"
                );
            }
            let prior_outcome =
                record.outcome.clone().ok_or(ErrorKind::InvalidData)?;
            record.retries.push(Retry {
                sequence: None,
                at: at.clone(),
                reason: reason.into(),
                prior_outcome,
                status: RetryStatus::Pending,
            });
            record.queue.as_mut().ok_or(ErrorKind::InvalidData)?.status =
                QueueStatus::Pending;
            Ok(((), true))
        })
        .await?;
        Ok(request)
    }

    pub async fn finish(
        &self,
        request: &Request,
        outcome: &Outcome,
    ) -> Result<()> {
        self.change(request, |record| {
            if !record.started {
                bail!(NotFound, "request has not been received");
            }
            if let Some(previous) = &record.outcome {
                if previous != outcome && record.delivery.is_some() {
                    bail!(
                        AlreadyExists,
                        "delivered request already has a different outcome"
                    );
                }
                if previous == outcome {
                    return Ok(((), false));
                }
            }
            record.outcome = Some(outcome.clone());
            for retry in &mut record.retries {
                if retry.status == RetryStatus::Started {
                    retry.status = RetryStatus::Finished;
                }
            }
            Ok(((), true))
        })
        .await
    }

    pub async fn outcome(&self, request: &Request) -> Result<Option<Outcome>> {
        match self.record(&request.id()).await? {
            Some(record) => {
                record.validate(request)?;
                Ok(record.outcome)
            }
            None => Ok(None),
        }
    }

    pub async fn delivered(
        &self,
        request: &Request,
        text: &str,
        receipt: &Value,
    ) -> Result<()> {
        // Validate
        if !receipt.as_object().is_some_and(|object| !object.is_empty()) {
            bail!(InvalidInput, "transport receipt is required");
        }
        let at = builtins::clock::wall_clock_now().await?.to_string();

        // Publish
        self.change(request, |record| {
            if !record.started {
                bail!(NotFound, "request has not been received");
            }
            if let Some(previous) = &record.delivery {
                if previous.text != text || previous.receipt != *receipt {
                    bail!(
                        AlreadyExists,
                        "request already has a different receipt"
                    );
                }
                return Ok(((), false));
            }
            record.delivery = Some(Delivery {
                at: at.clone(),
                text: text.into(),
                receipt: receipt.clone(),
            });
            Ok(((), true))
        })
        .await
    }

    pub async fn receipt(&self, request: &Request) -> Result<Option<Value>> {
        match self.record(&request.id()).await? {
            Some(record) => {
                record.validate(request)?;
                Ok(record.delivery.map(|delivery| delivery.receipt))
            }
            None => Ok(None),
        }
    }

    pub async fn contacted(
        &self,
        request: &Request,
        receipt: &Value,
    ) -> Result<()> {
        // Validate
        if !receipt.as_object().is_some_and(|object| !object.is_empty()) {
            bail!(InvalidInput, "contact receipt is required");
        }

        let at = builtins::clock::wall_clock_now().await?.to_string();

        // Publish
        self.change(request, |record| {
            if !record.started {
                bail!(NotFound, "request has not been received");
            }
            if let Some(previous) = &record.contact {
                if previous.receipt != *receipt {
                    bail!(
                        AlreadyExists,
                        "request already has a different contact receipt"
                    );
                }
                return Ok(((), false));
            }
            record.contact = Some(ContactReceipt {
                at: at.clone(),
                receipt: receipt.clone(),
            });
            Ok(((), true))
        })
        .await
    }

    pub async fn contact_receipt(
        &self,
        request: &Request,
    ) -> Result<Option<Value>> {
        match self.record(&request.id()).await? {
            Some(record) => {
                record.validate(request)?;
                Ok(record.contact.map(|value| value.receipt))
            }
            None => Ok(None),
        }
    }

    fn activation_path(&self, transport: &str) -> String {
        format!(
            "{}/transports/{}/activation.json",
            self.root,
            digest(transport.as_bytes())
        )
    }

    pub async fn prime_transport(
        &self,
        transport: &str,
        ids: &[String],
    ) -> Result<bool> {
        // Validate
        if transport.is_empty() || ids.iter().any(String::is_empty) {
            bail!(InvalidInput, "transport identity is incomplete");
        }
        let path = self.activation_path(transport);
        let activation = Activation {
            transport: transport.into(),
            at: builtins::clock::wall_clock_now().await?.to_string(),
            baseline: ids.iter().cloned().collect(),
        };

        // Publish
        for _ in 0..ATTEMPTS {
            if storage::read::<Activation>(self.fs, &path)
                .await?
                .0
                .is_some()
            {
                return Ok(false);
            }
            match storage::write(self.fs, &path, &activation, None).await {
                Ok(()) => return Ok(true),
                Err(error) if storage::retry(&error) => continue,
                Err(error) => return Err(error),
            }
        }
        bail!(WouldBlock, "transport changed during publication")
    }

    async fn inbox(
        &self,
        transport: &str,
        id: &str,
        request: Option<&Request>,
    ) -> Result<bool> {
        // Validate
        if transport.is_empty() || id.is_empty() {
            bail!(InvalidInput, "transport identity is incomplete");
        }
        let activation = storage::read::<Activation>(
            self.fs,
            &self.activation_path(transport),
        )
        .await?
        .0;
        if let Some(activation) = activation {
            for initial in &activation.baseline {
                if initial.as_bytes() == id.as_bytes() {
                    return Ok(false);
                }
            }
        }
        let path = format!(
            "{}/transports/{}/inbox/{}.json",
            self.root,
            digest(transport.as_bytes()),
            digest(id.as_bytes())
        );

        // Publish
        for _ in 0..ATTEMPTS {
            let (previous, key) =
                storage::read::<Inbox>(self.fs, &path).await?;
            let created = previous.is_none();
            let mut next = previous.unwrap_or_else(|| Inbox {
                transport: transport.into(),
                id: id.into(),
                request: None,
            });
            if let Some(incoming) = request {
                if next
                    .request
                    .as_ref()
                    .is_some_and(|previous| previous != incoming)
                {
                    bail!(
                        AlreadyExists,
                        "transport identifier names different contents"
                    );
                }
                if next.request.is_some() {
                    return Ok(true);
                }
                next.request = Some(incoming.clone());
            } else if !created {
                return Ok(false);
            }
            match storage::write(self.fs, &path, &next, key.as_deref()).await {
                Ok(()) => return Ok(true),
                Err(error) if storage::retry(&error) => continue,
                Err(error) => return Err(error),
            }
        }
        bail!(WouldBlock, "transport message changed during publication")
    }

    pub async fn claim_transport(
        &self,
        transport: &str,
        id: &str,
    ) -> Result<bool> {
        self.inbox(transport, id, None).await
    }

    async fn queue(&self, transport: &str, request: &Request) -> Result<bool> {
        if transport.is_empty() {
            bail!(InvalidInput, "transport is required");
        }
        // 교시: "이전 modec 설정은 컨트롤러 영역으로 1회 마이그레이션하라."
        // The original INSERT OR IGNORE retains a queued request and its
        // receipt when the device enumerates the same message again.
        if self.queued(transport, request).await? {
            return Ok(false);
        }
        let received = builtins::clock::wall_clock_now().await?.to_string();
        self.change(request, |record| {
            if let Some(previous) = &record.queue {
                if previous.transport != transport {
                    bail!(
                        AlreadyExists,
                        "request belongs to another transport"
                    );
                }
                return Ok((false, false));
            }
            record.queue = Some(Queue {
                received: received.clone(),
                transport: transport.into(),
                status: QueueStatus::Pending,
            });
            Ok((true, true))
        })
        .await
    }

    async fn queued(&self, transport: &str, request: &Request) -> Result<bool> {
        match self
            .record(&request.id())
            .await?
            .and_then(|record| record.queue)
        {
            Some(queue) if queue.transport == transport => Ok(true),
            Some(_) => {
                bail!(InvalidInput, "request belongs to another transport")
            }
            None => Ok(false),
        }
    }

    pub async fn enqueue(
        &self,
        transport: &str,
        request: &Request,
    ) -> Result<()> {
        self.queue(transport, request).await?;
        Ok(())
    }

    pub async fn incoming(
        &self,
        transport: &str,
        id: &str,
        request: &Request,
    ) -> Result<bool> {
        request.validate()?;
        // 교시: "응답체계가 정상 작동하는지, 그렇지 않다면 스스로 개선하도록
        // 해야 한다." A durable queue entry already owns this message,
        // including its original content and terminal delivery state.
        if self.queued(transport, request).await? {
            return Ok(false);
        }
        if !self.inbox(transport, id, Some(request)).await? {
            return Ok(false);
        }
        self.queue(transport, request).await
    }

    pub async fn pending(&self, transport: &str) -> Result<Vec<Request>> {
        // Recover an inbox publication interrupted before its queue record.
        let directory = format!(
            "{}/transports/{}/inbox",
            self.root,
            digest(transport.as_bytes())
        );
        for inbox in self.rows::<Inbox>(&directory).await? {
            if let Some(request) = inbox.request {
                self.queue(transport, &request).await?;
            }
        }

        // Read
        let mut records = self
            .rows::<Record>(&format!("{}/requests", self.root))
            .await?;
        records.sort_by(|a, b| {
            a.queue
                .as_ref()
                .map(|queue| &queue.received)
                .cmp(&b.queue.as_ref().map(|queue| &queue.received))
        });
        Ok(records
            .into_iter()
            .filter(|record| {
                record.queue.as_ref().is_some_and(|queue| {
                    queue.transport == transport
                        && queue.status == QueueStatus::Pending
                })
            })
            .map(|record| record.request)
            .collect())
    }

    pub async fn settle(&self, id: &str, status: QueueStatus) -> Result<()> {
        if status == QueueStatus::Pending {
            bail!(InvalidInput, "terminal transport state is required");
        }
        let request =
            self.record(id).await?.ok_or(ErrorKind::NotFound)?.request;
        self.change(&request, |record| {
            let queue = record.queue.as_mut().ok_or(ErrorKind::NotFound)?;
            if queue.status == status {
                return Ok(((), false));
            }
            if queue.status != QueueStatus::Pending {
                bail!(AlreadyExists, "transport request is already settled");
            }
            queue.status = status;
            Ok(((), true))
        })
        .await
    }

    pub async fn dequeue(&self, id: &str) -> Result<()> {
        self.settle(id, QueueStatus::Delivered).await
    }

    pub async fn observation(
        &self,
        request: &Request,
        source: &str,
        value: &Value,
    ) -> Result<()> {
        request.validate()?;
        if source.is_empty() {
            bail!(InvalidInput, "observation source is required");
        }
        let path = format!(
            "{}/observations/{}/{}.json",
            self.root,
            request.caller_key(),
            digest(source.as_bytes())
        );
        let at = builtins::clock::wall_clock_now().await?.to_string();
        let observation = Observation {
            source: source.into(),
            at,
            value: value.clone(),
        };
        for _ in 0..ATTEMPTS {
            let (_, key) = storage::read::<Observation>(self.fs, &path).await?;
            match storage::write(self.fs, &path, &observation, key.as_deref())
                .await
            {
                Ok(()) => {
                    return self
                        .event(request, json!({"observation": observation}))
                        .await;
                }
                Err(error) if storage::retry(&error) => continue,
                Err(error) => return Err(error),
            }
        }
        bail!(WouldBlock, "observation changed during publication")
    }

    pub async fn observations(&self, request: &Request) -> Result<Vec<Value>> {
        let path =
            format!("{}/observations/{}", self.root, request.caller_key());
        let mut rows = self.rows::<Observation>(&path).await?;
        rows.sort_by(|a, b| a.at.cmp(&b.at));
        Ok(rows
            .into_iter()
            .map(|row| {
                json!({
                    "id":format!("{}:{}",row.source,row.at),
                    "source":row.source,"at":row.at,"value":row.value,
                })
            })
            .collect())
    }

    pub async fn history(&self, request: &Request) -> Result<Vec<Value>> {
        self.messages(request, false).await
    }

    pub async fn conversation(&self, request: &Request) -> Result<Vec<Value>> {
        if let Some(record) = self.record(&request.id()).await? {
            record.validate(request)?;
            if let Some(history) = record.conversation {
                return Ok(history);
            }
        }
        self.messages(request, true).await
    }

    pub async fn remember_conversation(
        &self,
        request: &Request,
        history: &[Value],
    ) -> Result<()> {
        self.change(request, |record| {
            let history = history.to_vec();
            if record.conversation.as_ref() == Some(&history) {
                return Ok(((), false));
            }
            record.conversation = Some(history);
            Ok(((), true))
        })
        .await
    }

    async fn messages(
        &self,
        request: &Request,
        received: bool,
    ) -> Result<Vec<Value>> {
        let mut rows = self
            .rows::<Record>(&format!("{}/requests", self.root))
            .await?;
        rows.sort_by(|a, b| a.at.cmp(&b.at));
        let caller = request.caller_key();
        let mut messages = Vec::new();
        for row in rows {
            if !row.started
                || row.request.id() == request.id()
                || row.request.caller_key() != caller
                || (!received && row.delivery.is_none())
            {
                continue;
            }
            messages.push(json!({"role":"user","content":row.request.text}));
            if let Some(delivery) = row.delivery {
                messages
                    .push(json!({"role":"assistant","content":delivery.text}));
            }
        }
        Ok(messages)
    }

    pub async fn delivered_message(
        &self,
        request: &Request,
        id: &str,
        text: &str,
    ) -> Result<bool> {
        let rows = self
            .rows::<Record>(&format!("{}/requests", self.root))
            .await?;
        Ok(rows.into_iter().any(|row| {
            row.request.transport == request.transport
                && row.request.account == request.account
                && row.request.conversation == request.conversation
                && row.delivery.is_some_and(|delivery| {
                    (delivery.receipt["channel_id"] == request.conversation
                        || (delivery.receipt["conversation"]
                            == request.conversation
                            && delivery.receipt["transport"]
                                == request.transport
                            && delivery.receipt["account"] == request.account))
                        && delivery.receipt["message_id"] == id
                        && delivery.text == text
                })
        }))
    }

    pub async fn previous_result(
        &self,
        request: &Request,
    ) -> Result<Option<Value>> {
        self.delivered_result(request, None).await
    }

    pub async fn delivered_result(
        &self,
        request: &Request,
        reference: Option<&str>,
    ) -> Result<Option<Value>> {
        let rows = match reference {
            Some(id) => self.record(id).await?.into_iter().collect(),
            None => {
                self.rows::<Record>(&format!("{}/requests", self.root))
                    .await?
            }
        };
        let caller = request.caller_key();
        let latest = rows
            .into_iter()
            .filter(|row| {
                row.request.id() != request.id()
                    && row.request.caller_key() == caller
                    && row.delivery.is_some()
            })
            .max_by(|a, b| {
                a.delivery
                    .as_ref()
                    .map(|value| &value.at)
                    .cmp(&b.delivery.as_ref().map(|value| &value.at))
            });
        Ok(latest.and_then(|row| row.delivery.map(|delivery| json!({
            "request":row.request,"outcome":row.outcome,"at":delivery.at,"receipt":delivery.receipt,
        }))))
    }

    pub async fn event(&self, request: &Request, value: Value) -> Result<()> {
        // Identity
        request.validate()?;
        let now = builtins::clock::wall_clock_now().await?;
        let mut random = [0; 16];
        builtins::clock::fill_random(&mut random).await?;
        let path = format!(
            "{}/events/{:020}-{}.json",
            self.root,
            now.as_microsecond(),
            wasm_direct_fs::hex(&random)
        );
        let row = Event {
            sequence: None,
            seconds: now.as_second(),
            request: request.id(),
            at: now.to_string(),
            value,
        };

        // Publish
        storage::write(self.fs, &path, &row, None).await
    }

    pub async fn events(&self) -> Result<Vec<Value>> {
        let mut events =
            self.rows::<Event>(&format!("{}/events", self.root)).await?;
        // A retry and its prior outcome share the request's conditional row.
        for record in self
            .rows::<Record>(&format!("{}/requests", self.root))
            .await?
        {
            for retry in record.retries {
                if retry.sequence.is_some() {
                    continue;
                }
                events.push(Event {
                    sequence: None, seconds: 0, request: record.request.id(), at: retry.at, value: json!({"retry_scheduled":true,"reason":retry.reason}) });
            }
        }
        events.sort_by(|a, b| a.at.cmp(&b.at));
        Ok(events.into_iter().map(|event| event.value).collect())
    }

    pub async fn recent_events(&self, seconds: i64) -> Result<Vec<Value>> {
        // Validate
        if seconds < 0 {
            bail!(InvalidInput, "event interval must be nonnegative");
        }
        let since = builtins::clock::wall_clock_now()
            .await?
            .as_second()
            .saturating_sub(seconds);
        // 교시: "모든 기능이 바로 수행되고"
        // Event names begin with their publication timestamp. Skip older
        // objects before reading their stored rows into the learning input.
        let minimum = format!("{:020}-", since.saturating_mul(1_000_000));
        let events = self
            .rows_after::<Event>(
                &format!("{}/events", self.root),
                Some(&minimum),
            )
            .await?;
        let mut rows = Vec::new();
        for event in events {
            if event.seconds < since || !event.value["status"].is_string() {
                continue;
            }
            let Some(record) = self.record(&event.request).await? else {
                continue;
            };
            if record.started && record.request.result_schema.is_none() {
                rows.push(json!({"request":record.request,"event":event.value,"outcome":record.outcome,"receipt":record.delivery.map(|delivery|delivery.receipt)}));
            }
        }
        Ok(rows)
    }

    async fn rows<T: DeserializeOwned>(
        &self,
        directory: &str,
    ) -> Result<Vec<T>> {
        self.rows_after(directory, None).await
    }

    // 교시: "모든 기능이 바로 수행되고"
    async fn rows_after<T: DeserializeOwned>(
        &self,
        directory: &str,
        minimum: Option<&str>,
    ) -> Result<Vec<T>> {
        let mut rows = Vec::new();
        let mut start = 0;
        loop {
            // Read a directory page
            let (total, names) =
                match self.fs.names_window(directory, start, PAGE_SIZE).await {
                    Ok(value) => value,
                    Err(error) if *error.kind() == ErrorKind::NotFound => break,
                    Err(error) => return Err(error),
                };
            if names.is_empty() {
                break;
            }
            start += names.len();
            // 교시: "모든 기능이 바로 수행되고"
            let page: Vec<Option<T>> = stream::iter(
                names
                    .into_iter()
                    .filter(|name| {
                        minimum.is_none_or(|minimum| name.as_str() >= minimum)
                    })
                    .map(|name| async move {
                        storage::read(self.fs, &format!("{directory}/{name}"))
                            .await
                            .map(|value| value.0)
                    }),
            )
            .buffer_unordered(16)
            .try_collect()
            .await?;
            rows.extend(page.into_iter().flatten());
            if start >= total {
                break;
            }
        }
        Ok(rows)
    }
}
