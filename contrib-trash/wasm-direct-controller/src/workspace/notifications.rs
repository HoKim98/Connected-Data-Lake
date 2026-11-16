// 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며, 콘솔은 stateless
// frontend 일 뿐이다."
//! Notification pages published by the local workspace task.
use super::{consts::*, publish};
use alloc::{format, string::String, vec::Vec};
use serde::{Deserialize, Serialize};
use serde_json::json;
use wasm_direct_console::{User, model::tenant, storage};
use wasm_direct_core::{builtins, error::ErrorKind, result::Result};
use wasm_direct_fs::Filesystem;

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Message {
    id: String,
    message: String,
    level: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    sequence: u64,
    created_at: i64,
    #[serde(flatten)]
    message: Message,
}

#[derive(Default, Deserialize, Serialize)]
struct Page {
    number: u64,
    entries: Vec<Entry>,
}

async fn append(fs: Filesystem, root: &str, input: Message) -> Result<Entry> {
    if input.id.is_empty()
        || input.id.len() > NOTIFICATION_ID_BYTES
        || !input
            .id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        || input.message.trim().is_empty()
        || input.message.len() > NOTIFICATION_MESSAGE_BYTES
        || !matches!(
            input.level.as_str(),
            "info" | "success" | "warning" | "error"
        )
    {
        return Err(ErrorKind::InvalidInput.into());
    }
    let path = format!("{root}/current.json");
    let created_at = builtins::clock::wall_clock_now().await?.as_second();
    let (page, _) = storage::read::<Page>(fs, &path).await?;
    let mut page = page.unwrap_or_default();
    if let Some(entry) = page
        .entries
        .iter()
        .find(|entry| entry.message.id == input.id)
    {
        return Ok(entry.clone());
    }
    if page.number > 0 {
        let (previous, _) = storage::read::<Page>(
            fs,
            &format!("{root}/pages/{}.json", page.number - 1),
        )
        .await?;
        if let Some(entry) = previous.as_ref().and_then(|page| {
            page.entries
                .iter()
                .find(|entry| entry.message.id == input.id)
        }) {
            return Ok(entry.clone());
        }
    }
    if page.entries.len() == NOTIFICATION_PAGE_SIZE {
        // 교시: "해당 작업담당자 task 를 전용으로 만들어 작업을 비동기
        // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
        // Archive completion precedes the next current-page publication.
        let archive = format!("{root}/pages/{}.json", page.number);
        publish(fs, &archive, &page).await?;
        page = Page {
            number: page.number.checked_add(1).ok_or(ErrorKind::InvalidData)?,
            entries: Vec::new(),
        };
    }
    let sequence = page
        .number
        .checked_mul(NOTIFICATION_PAGE_SIZE as u64)
        .and_then(|value| value.checked_add(page.entries.len() as u64 + 1))
        .ok_or(ErrorKind::InvalidData)?;
    let entry = Entry {
        sequence,
        created_at,
        message: input,
    };
    page.entries.push(entry.clone());
    publish(fs, &path, &page).await?;
    Ok(entry)
}

pub async fn dispatch(
    fs: Filesystem,
    user: &User,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<Vec<u8>> {
    let root = format!("users/{}/notifications", tenant(&user.sub));
    if method == "POST" && path == NOTIFICATIONS_PATH {
        return Ok(serde_json::to_vec(
            &append(fs, &root, serde_json::from_slice(body)?).await?,
        )?);
    }
    let (current, _) =
        storage::read::<Page>(fs, &format!("{root}/current.json")).await?;
    let current = current.unwrap_or_default();
    let total = current.entries.last().map_or(0, |entry| entry.sequence);
    let read_path = format!("{root}/read.json");
    if method == "PUT" && path == NOTIFICATIONS_READ_PATH {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Read {
            sequence: u64,
        }
        let incoming: Read = serde_json::from_slice(body)?;
        let (read, _) = storage::read::<u64>(fs, &read_path).await?;
        let read = read.unwrap_or(0).max(incoming.sequence.min(total));
        publish(fs, &read_path, &read).await?;
        return Ok(serde_json::to_vec(&json!({"readThrough":read}))?);
    }
    if method != "GET" {
        return Err(ErrorKind::NotFound.into());
    }
    let mut page = if path == NOTIFICATIONS_PATH {
        current
    } else if let Some(number) = path.strip_prefix(NOTIFICATIONS_PAGES_PATH) {
        let number =
            number.parse::<u64>().map_err(|_| ErrorKind::InvalidInput)?;
        if number >= current.number {
            return Err(ErrorKind::NotFound.into());
        }
        storage::read::<Page>(fs, &format!("{root}/pages/{number}.json"))
            .await?
            .0
            .ok_or(ErrorKind::NotFound)?
    } else {
        return Err(ErrorKind::NotFound.into());
    };
    let (read, _) = storage::read::<u64>(fs, &read_path).await?;
    page.entries.reverse();
    Ok(serde_json::to_vec(&json!({
        "entries":page.entries,"total":total,"readThrough":read.unwrap_or(0),
        "unread":total.saturating_sub(read.unwrap_or(0)),"previousPage":page.number.checked_sub(1),
    }))?)
}
