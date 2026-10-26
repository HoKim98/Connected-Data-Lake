use alloc::{collections::BTreeMap, string::String, vec, vec::Vec};

use serde::{Deserialize, Serialize};
use wasm_direct_core::result::Result;
use wasm_direct_fs::Filesystem;

use crate::{
    Journal, Outcome, Request,
    channel::Identity,
    journal::{QueueStatus, Record, RetryStatus},
    request::digest,
    settings::Settings,
};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelActivity {
    pub id: String,
    pub identity: Identity,
    #[serde(default)]
    pub name: String,
    pub requests: u64,
    pub delivered: u64,
    pub attention: u64,
    pub last_at: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Message {
    pub id: String,
    // 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라."
    pub message_id: String,
    pub channel: String,
    pub sender: String,
    #[serde(default)]
    pub sender_name: String,
    pub conversation: String,
    pub received_at: String,
    pub text: String,
    #[serde(default)]
    pub files: Vec<Attachment>,
    pub response: Option<String>,
    pub delivered_at: Option<String>,
    pub outcome: Option<Outcome>,
    #[serde(default)]
    pub can_retry: bool,
    #[serde(default)]
    pub retrying: bool,
    #[serde(default)]
    pub retries: Vec<Recovery>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Recovery {
    pub at: String,
    pub reason: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Attachment {
    pub name: String,
    pub media_type: String,
    pub bytes: u64,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Activity {
    pub channels: Vec<ChannelActivity>,
    pub messages: Vec<Message>,
    pub next: Option<String>,
}

pub fn channel_id(transport: &str, account: &str) -> Result<String> {
    Ok(digest(&serde_json::to_vec(&(transport, account))?))
}

impl Activity {
    pub async fn read(
        fs: Filesystem,
        subject: &str,
        channel: Option<&str>,
        after: Option<&str>,
    ) -> Result<Self> {
        // Read
        let Some(journal) = Journal::find(fs, subject).await? else {
            if channel.is_some() {
                return Err(wasm_direct_core::error::ErrorKind::NotFound.into());
            }
            return Ok(Self::default());
        };
        let mut activity =
            Self::from_records(journal.records().await?, channel, after)?;
        activity.names(fs, subject).await?;
        Ok(activity)
    }

    /// The original explicit recovery publishes through Journal::retry.
    /// It neither changes a response policy nor replays a delivered request.
    pub async fn retry(
        fs: Filesystem,
        subject: &str,
        message: &str,
        reason: &str,
    ) -> Result<(Request, Message)> {
        use wasm_direct_core::error::ErrorKind;

        if message.len() != 64
            || !message.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(ErrorKind::InvalidInput.into());
        }
        let journal = Journal::find(fs, subject)
            .await?
            .ok_or(ErrorKind::NotFound)?;
        let record =
            journal.record(message).await?.ok_or(ErrorKind::NotFound)?;
        if !record.started || record.request.result_schema.is_some() {
            return Err(ErrorKind::InvalidInput.into());
        }
        let request = journal.retry(message, reason).await?;
        fs.flush().await?;
        let record =
            journal.record(message).await?.ok_or(ErrorKind::NotFound)?;
        let mut activity = Self::from_records(vec![record], None, None)?;
        activity.names(fs, subject).await?;
        let message = activity.messages.pop().ok_or(ErrorKind::NotFound)?;
        Ok((request, message))
    }

    async fn names(&mut self, fs: Filesystem, subject: &str) -> Result<()> {
        if let Some(config) = Settings::read(fs, subject).await?.config {
            for channel in &mut self.channels {
                if let Some(contact) = config.contact(
                    &channel.identity.transport,
                    &channel.identity.account,
                ) {
                    channel.name = contact.name.clone();
                }
            }
            for message in &mut self.messages {
                if let Some(channel) = self
                    .channels
                    .iter()
                    .find(|channel| channel.id == message.channel)
                    && let Some(contact) = config
                        .contact(&channel.identity.transport, &message.sender)
                {
                    message.sender_name = contact.name.clone();
                }
            }
        }
        Ok(())
    }

    pub fn from_records(
        records: Vec<Record>,
        channel: Option<&str>,
        after: Option<&str>,
    ) -> Result<Self> {
        let mut channels = BTreeMap::<String, ChannelActivity>::new();
        let mut rows = Vec::new();
        for record in records {
            let request = &record.request;
            // Internal structured tool requests are not conversations.
            if !record.started || request.result_schema.is_some() {
                continue;
            }
            let received: jiff::Timestamp = record.at.parse()?;
            let id = channel_id(&request.transport, &request.account)?;
            let retrying = record
                .retries
                .last()
                .is_some_and(|retry| retry.status != RetryStatus::Finished);
            let entry =
                channels
                    .entry(id.clone())
                    .or_insert_with(|| ChannelActivity {
                        id: id.clone(),
                        identity: Identity {
                            transport: request.transport.clone(),
                            account: request.account.clone(),
                        },
                        name: String::new(),
                        requests: 0,
                        delivered: 0,
                        attention: 0,
                        last_at: record.at.clone(),
                    });
            entry.requests += 1;
            entry.delivered += u64::from(record.delivery.is_some());
            entry.attention += u64::from(
                matches!(record.outcome, Some(Outcome::Unable { .. }))
                    && record.delivery.is_none()
                    && !retrying,
            );
            if received > entry.last_at.parse::<jiff::Timestamp>()? {
                entry.last_at = record.at.clone();
            }
            if channel.is_some_and(|channel| channel != id) {
                continue;
            }
            rows.push((
                received,
                Message {
                    can_retry: record.delivery.is_none()
                        && matches!(
                            record.outcome,
                            Some(Outcome::Unable { .. })
                        )
                        && record.queue.as_ref().is_some_and(|queue| {
                            queue.status == QueueStatus::ContactRequired
                        }),
                    retrying,
                    retries: record
                        .retries
                        .into_iter()
                        .map(|retry| Recovery {
                            at: retry.at,
                            reason: retry.reason,
                        })
                        .collect(),
                    id: request.id(),
                    message_id: request.message_id.clone(),
                    channel: id,
                    sender: request.sender.clone(),
                    sender_name: String::new(),
                    conversation: request.conversation.clone(),
                    received_at: record.at,
                    text: record.content.as_ref().map_or_else(
                        || request.text.clone(),
                        |content| content.text.clone(),
                    ),
                    files: record
                        .content
                        .into_iter()
                        .flat_map(|content| content.files)
                        .map(|file| Attachment {
                            name: file.name,
                            media_type: file.media_type,
                            bytes: file.bytes,
                        })
                        .collect(),
                    response: record
                        .delivery
                        .as_ref()
                        .map(|delivery| delivery.text.clone()),
                    delivered_at: record.delivery.map(|delivery| delivery.at),
                    outcome: record.outcome,
                },
            ));
        }
        if channel.is_some_and(|id| !channels.contains_key(id)) {
            return Err(wasm_direct_core::error::ErrorKind::NotFound.into());
        }
        rows.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.id.cmp(&a.1.id)));
        let start = match after {
            Some(id) => rows
                .iter()
                .position(|(_, row)| row.id == id)
                .map(|index| index + 1)
                .ok_or(wasm_direct_core::error::ErrorKind::NotFound)?,
            None => 0,
        };
        let end = (start + 40).min(rows.len());
        let next = if end < rows.len() {
            Some(rows[end - 1].1.id.clone())
        } else {
            None
        };
        let messages = rows
            .into_iter()
            .skip(start)
            .take(40)
            .map(|(_, row)| row)
            .collect();
        Ok(Self {
            channels: channels.into_values().collect(),
            messages,
            next,
        })
    }
}
