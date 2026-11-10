//! Watches: the journal read from a resource version on, as a stream of
//! `{"type": …, "object": …}` frames.
//!
//! A watch reads `journal.jsonl` outside the store lock. It keeps its byte
//! offset and the journal's `base`; a compaction replaces the file and
//! changes the base, and the watch then reads the new file from its start,
//! skipping the records it already sent. A resource version older than the
//! oldest record the journal keeps answers one `ERROR` frame with a 410
//! Status, after which a client lists again.

use alloc::{
    borrow::ToOwned,
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::time::Duration;

use serde_json::{Value, json};
use wasm_direct_core::{
    builtins,
    fs::FileOptions,
    futures::{Stream, stream},
    result::Result,
};

use crate::{
    clock::Instant,
    io, json,
    registry::Resource,
    select::Selector,
    status::ApiError,
    table::{self, Form, Include},
};

/// One watch, ready to stream.
#[derive(Clone, Debug)]
pub struct Watch {
    pub store_dir: String,
    /// The storage key prefix the watch follows.
    pub prefix: String,
    pub resource: Resource,
    pub labels: Selector,
    pub fields: Selector,
    /// The resource version the stream starts after.
    pub since: u64,
    /// Objects sent as `ADDED` first (a watch from version `0`, or one
    /// asking for `sendInitialEvents`).
    pub initial: Vec<Value>,
    /// Whether a bookmark annotated `k8s.io/initial-events-end` follows the
    /// initial objects (`sendInitialEvents=true`).
    pub initial_end: bool,
    pub form: Form,
    pub include: Include,
    pub deadline: Instant,
    pub poll_ms: u64,
    pub heartbeat_secs: i64,
    pub bookmarks: bool,
}

struct State {
    watch: Watch,
    offset: u64,
    base: Option<u64>,
    headers: bool,
    started: bool,
    beat: Instant,
    done: bool,
}

impl State {
    fn frame(&mut self, change: &str, object: &Value, now: Instant) -> Vec<u8> {
        let resource = &self.watch.resource;
        let object = match self.watch.form {
            Form::Table => {
                let version =
                    json::text(object, &["metadata", "resourceVersion"])
                        .to_owned();
                let mut presented = crate::api::present(resource, object);
                if json::text(&presented, &["metadata", "resourceVersion"])
                    .is_empty()
                {
                    json::object_mut(&mut presented, &["metadata"])
                        .insert("resourceVersion".to_string(), json!(version));
                }
                let table = table::table(
                    resource,
                    core::slice::from_ref(&presented),
                    now,
                    self.watch.include,
                    &version,
                    None,
                    !self.headers,
                );
                self.headers = true;
                table
            }
            Form::Metadata => table::partial(object),
            Form::Object => crate::api::present(resource, object),
        };
        let mut bytes =
            json::bytes(&json!({ "type": change, "object": object }));
        bytes.push(b'\n');
        bytes
    }

    fn matches(&self, object: &Value) -> bool {
        self.watch.labels.matches_labels(object)
            && self.watch.fields.matches_fields(object)
    }

    /// Reads the journal past the offset; answers the frames of the new
    /// records, or the 410 frame.
    async fn poll(&mut self, now: Instant) -> Result<Vec<u8>> {
        let journal = format!("{}/journal.jsonl", self.watch.store_dir);
        let Some(file) =
            io::open(&journal, FileOptions::default().read_only()).await?
        else {
            return Ok(Vec::new());
        };
        let head = {
            let mut head = Vec::new();
            let read = builtins::pipe::pread(
                wasm_direct_core::fd::AsRawFd::as_raw_fd(&file),
                0,
                &mut head,
                64,
                false,
            )
            .await;
            match read {
                Ok(_) => head,
                Err(error) => {
                    if let Err(error) = file.close().await {
                        ::wasm_direct_core::tracing::warn!(
                            "failed to close a file: {error}"
                        );
                    }
                    return Err(error);
                }
            }
        };
        let base = base_of(&head);
        let fresh = self.base != base;
        if fresh {
            self.offset = 0;
        }
        let bytes = io::read_from(&file, self.offset).await;
        file.close().await?;
        let bytes = bytes?;
        let complete = bytes
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(0, |end| end + 1);
        let records: Vec<(u64, Value)> = bytes[..complete]
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty() && !line.starts_with(b"{\"base\""))
            .filter_map(|line| serde_json::from_slice::<Value>(line).ok())
            .filter_map(|record| Some((record.get("seq")?.as_u64()?, record)))
            .collect();
        if fresh && !self.started {
            // the first read decides whether the journal still reaches back
            // to the requested version
            let oldest = records.first().map_or_else(
                || base.unwrap_or(0),
                |(seq, _)| seq.saturating_sub(1),
            );
            if self.watch.since < oldest && self.watch.since < base.unwrap_or(0)
            {
                let status = ApiError::gone(format!(
                    "too old resource version: {} ({})",
                    self.watch.since, oldest
                ))
                .status();
                let mut frame =
                    json::bytes(&json!({ "type": "ERROR", "object": status }));
                frame.push(b'\n');
                self.done = true;
                return Ok(frame);
            }
        }
        let mut out = Vec::new();
        for (seq, record) in &records {
            if *seq <= self.watch.since {
                continue;
            }
            self.watch.since = *seq;
            let key = json::text(record, &["key"]);
            if !key.starts_with(&self.watch.prefix) {
                continue;
            }
            let Some(object) = record.get("object") else {
                continue;
            };
            if !self.matches(object) {
                continue;
            }
            let change = json::text(record, &["type"]).to_owned();
            out.extend(self.frame(&change, object, now));
        }
        self.started = true;
        self.base = base;
        self.offset = self
            .offset
            .saturating_add(u64::try_from(complete).unwrap_or(0));
        Ok(out)
    }

    async fn next(&mut self) -> Option<Result<Vec<u8>>> {
        if self.done {
            return None;
        }
        if !self.watch.initial.is_empty() || self.watch.initial_end {
            let initial = core::mem::take(&mut self.watch.initial);
            let now = Instant::now().await.unwrap_or(self.beat);
            let mut out = Vec::new();
            for object in &initial {
                out.extend(self.frame("ADDED", object, now));
            }
            if core::mem::take(&mut self.watch.initial_end) {
                let bookmark = json!({
                    "type": "BOOKMARK",
                    "object": {
                        "kind": self.watch.resource.kind,
                        "apiVersion": self.watch.resource.api_version(),
                        "metadata": {
                            "resourceVersion": self.watch.since.to_string(),
                            "annotations": { "k8s.io/initial-events-end": "true" },
                        },
                    },
                });
                out.extend(json::bytes(&bookmark));
                out.push(b'\n');
            }
            return Some(Ok(out));
        }
        loop {
            let now = match Instant::now().await {
                Ok(now) => now,
                Err(error) => return Some(Err(error)),
            };
            if now >= self.watch.deadline {
                self.done = true;
                return None;
            }
            match self.poll(now).await {
                Ok(frames) if !frames.is_empty() => {
                    self.beat = now;
                    return Some(Ok(frames));
                }
                Ok(_) => {}
                Err(error) => return Some(Err(error)),
            }
            if self.beat.secs_until(now) >= self.watch.heartbeat_secs {
                self.beat = now;
                if self.watch.bookmarks {
                    let bookmark = json!({
                        "type": "BOOKMARK",
                        "object": {
                            "kind": self.watch.resource.kind,
                            "apiVersion": self.watch.resource.api_version(),
                            "metadata": { "resourceVersion": self.watch.since.to_string() },
                        },
                    });
                    let mut frame = json::bytes(&bookmark);
                    frame.push(b'\n');
                    return Some(Ok(frame));
                }
                // whitespace between frames: a JSON stream decoder skips it,
                // and the write tells a closed connection apart
                return Some(Ok(b"\n".to_vec()));
            }
            if let Err(error) =
                builtins::time::sleep(Duration::from_millis(self.watch.poll_ms))
                    .await
            {
                return Some(Err(error));
            }
        }
    }
}

/// The `base` of a journal header line.
fn base_of(head: &[u8]) -> Option<u64> {
    let end = head
        .iter()
        .position(|byte| *byte == b'\n')
        .unwrap_or(head.len());
    let value: Value = serde_json::from_slice(&head[..end]).ok()?;
    value.get("base")?.as_u64()
}

/// The frames of a watch.
pub fn stream(
    watch: Watch,
    now: Instant,
) -> impl Stream<Item = Result<Vec<u8>>> {
    let state = State {
        watch,
        offset: 0,
        base: None,
        headers: false,
        started: false,
        beat: now,
        done: false,
    };
    stream::unfold(state, |mut state| async move {
        let item = state.next().await?;
        Some((item, state))
    })
}

/// Container output as a stream: the files once, then, when following, the
/// bytes they grow by until the pod is gone.
pub fn log_stream(log: crate::api::Log) -> impl Stream<Item = Result<Vec<u8>>> {
    struct LogState {
        log: crate::api::Log,
        offsets: Vec<u64>,
        first: bool,
        done: bool,
    }
    let offsets = alloc::vec![0; log.files.len()];
    let state = LogState {
        log,
        offsets,
        first: true,
        done: false,
    };
    stream::unfold(state, |mut state| async move {
        if state.done {
            return None;
        }
        loop {
            let mut out = Vec::new();
            for (index, path) in state.log.files.iter().enumerate() {
                let Ok(Some(file)) =
                    io::open(path, FileOptions::default().read_only()).await
                else {
                    continue;
                };
                let read = io::read_from(&file, state.offsets[index]).await;
                if let Err(error) = file.close().await {
                    ::wasm_direct_core::tracing::warn!(
                        "failed to close a file: {error}"
                    );
                }
                if let Ok(bytes) = read {
                    state.offsets[index] +=
                        u64::try_from(bytes.len()).unwrap_or(0);
                    out.extend(bytes);
                }
            }
            if state.first {
                state.first = false;
                if let Some(lines) = state.log.tail_lines {
                    out = tail(&out, lines);
                }
                if let Some(limit) = state.log.limit_bytes {
                    out.truncate(limit);
                }
                if !state.log.follow {
                    state.done = true;
                    return Some((Ok(out), state));
                }
            }
            if !out.is_empty() {
                return Some((Ok(out), state));
            }
            if pod_gone(&state.log).await {
                return None;
            }
            if builtins::time::sleep(Duration::from_millis(state.log.poll_ms))
                .await
                .is_err()
            {
                return None;
            }
        }
    })
}

/// Whether the pod of a followed log left the store.
async fn pod_gone(log: &crate::api::Log) -> bool {
    let settings = crate::settings::Settings {
        state: log.store_dir.trim_end_matches("/kube").to_owned(),
        kube: crate::settings::Kube::default(),
    };
    match crate::store::Store::open(&settings, false).await {
        Ok(store) => {
            let gone = store.get(&log.pod_key).is_none();
            if let Err(error) = store.release().await {
                ::wasm_direct_core::tracing::warn!(
                    "failed to release the store: {error}"
                );
            }
            gone
        }
        Err(_) => true,
    }
}

/// The last `lines` lines of a text.
fn tail(text: &[u8], lines: usize) -> Vec<u8> {
    let mut count = 0usize;
    let body = text.strip_suffix(b"\n").unwrap_or(text);
    for (index, byte) in body.iter().enumerate().rev() {
        if *byte == b'\n' {
            count += 1;
            if count == lines {
                return text[index + 1..].to_vec();
            }
        }
    }
    if lines == 0 {
        Vec::new()
    } else {
        text.to_vec()
    }
}
