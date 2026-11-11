//! Volatile rows owned by one eDMA task for the resident lifetime.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use serde_json::{Value, json};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    fd::{AsRawFd, FromRawFd, RawFd},
    fs::{File, FileOptions},
    future::{LocalJoinHandle, spawn_local},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

use crate::{Filesystem, clock, consts, host, layout, object, table, window};

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라 wasm-direct-core
// task spawn + pipe2" The resident retains the queue and rows across
// implementation replacement.
#[repr(C)]
struct Request {
    operation: Vec<u8>,
    data: Vec<u8>,
    complete: TypedTx<Result<Answer>>,
}

#[repr(C)]
struct Answer {
    value: Vec<u8>,
    data: Vec<u8>,
}

pub(crate) struct Reply {
    pub(crate) value: Value,
    pub(crate) data: Vec<u8>,
}

#[derive(Clone, Copy)]
pub(crate) struct Client(RawFd);

impl Client {
    pub(crate) fn at(root: &str) -> Option<Self> {
        root.strip_prefix(consts::memory::ROOT)?
            .parse()
            .ok()
            .map(Self)
    }

    pub(crate) async fn call(
        self,
        operation: Value,
        data: Vec<u8>,
    ) -> Result<Reply> {
        let replies = builtins::pipe::pipe2(consts::memory::REPLIES).await?;
        let requests: TypedTx<Request, RawFd> =
            unsafe { TypedTx::from_raw_fd(self.0)? };
        let sent = requests
            .send(Request {
                operation: serde_json::to_vec(&operation)?,
                data,
                complete: replies.tx,
            })
            .await;
        let result = match sent {
            Ok(()) => replies.rx.next().await,
            Err(error) => Err(error),
        };
        let closed = replies.rx.close().await;
        let answer = result??;
        closed?;
        Ok(Reply {
            value: serde_json::from_slice(&answer.value)?,
            data: answer.data,
        })
    }
}

pub(crate) async fn open() -> Result<(Filesystem, LocalJoinHandle<Result<()>>)>
{
    let requests = builtins::pipe::pipe2(consts::memory::REQUESTS).await?;
    let root = format!("{}{}", consts::memory::ROOT, requests.tx.as_raw_fd());
    let filesystem = Filesystem::new(root.leak());
    Ok((filesystem, spawn_local(run(requests))))
}

struct Entry {
    data: Vec<u8>,
    object: String,
    created: i64,
    modified: i64,
}

impl Entry {
    fn metadata(&self, name: &str) -> Value {
        json!({"name":name,"algorithm":object::ALGORITHM,
            "object":self.object,"size":self.data.len(),
            "created":self.created,"modified":self.modified})
    }
}

#[derive(Default)]
struct State {
    entries: BTreeMap<String, Entry>,
    directories: BTreeSet<String>,
}

impl State {
    fn mkdir(&mut self, name: &str) {
        let mut parent = name;
        while self.directories.insert(parent.to_string()) {
            if parent.is_empty() {
                break;
            }
            parent = layout::parent(parent);
        }
    }

    fn write(&mut self, name: &str, data: Vec<u8>, at: i64) -> Value {
        self.mkdir(layout::parent(name));
        let entry = Entry {
            object: object::key(&data),
            data,
            created: self.entries.get(name).map_or(at, |entry| entry.created),
            modified: at,
        };
        let metadata = entry.metadata(name);
        self.entries.insert(name.to_string(), entry);
        metadata
    }

    fn execute(
        &mut self,
        request: &Value,
        data: Vec<u8>,
        at: i64,
    ) -> Result<Reply> {
        let operation = Operation::of(text(request, "operation")?)
            .ok_or(ErrorKind::InvalidInput)?;
        let name = request["name"].as_str().unwrap_or_default();
        let mut contents = Vec::new();
        let value = match operation {
            Operation::Read | Operation::Object => {
                let entry = if operation == Operation::Read {
                    self.entries.get(name)
                } else {
                    let key = text(request, "key")?;
                    self.entries.values().find(|entry| entry.object == key)
                }
                .ok_or(ErrorKind::NotFound)?;
                contents.extend_from_slice(window(
                    &entry.data,
                    request["offset"].as_u64().unwrap_or_default(),
                    request["length"].as_u64(),
                ));
                entry.metadata(name)
            }
            Operation::Write => {
                if request["conditional"] == true
                    && self.entries.get(name).map(|entry| entry.object.as_str())
                        != request["expected"].as_str()
                {
                    Value::Null
                } else {
                    self.write(name, data, at)
                }
            }
            Operation::Batch => {
                let entries = request["entries"]
                    .as_array()
                    .ok_or(ErrorKind::InvalidData)?;
                let mut offset = 0usize;
                let mut rows = Vec::with_capacity(entries.len());
                for entry in entries {
                    let name = text(entry, "name")?;
                    let length = usize::try_from(
                        entry["size"].as_u64().ok_or(ErrorKind::InvalidData)?,
                    )
                    .map_err(|_| ErrorKind::InvalidData)?;
                    let end = offset
                        .checked_add(length)
                        .ok_or(ErrorKind::InvalidData)?;
                    let bytes =
                        data.get(offset..end).ok_or(ErrorKind::InvalidData)?;
                    rows.push(self.write(name, bytes.to_vec(), at));
                    offset = end;
                }
                Value::Array(rows)
            }
            Operation::Mkdir => {
                self.mkdir(name);
                Value::Null
            }
            Operation::Directory => self.directories.contains(name).into(),
            Operation::List => {
                if !self.directories.contains(name) {
                    return Err(ErrorKind::NotFound.into());
                }
                let prefix = if name.is_empty() {
                    String::new()
                } else {
                    format!("{name}/")
                };
                let mut entries = BTreeMap::<String, bool>::new();
                for (entry, directory) in self
                    .entries
                    .keys()
                    .map(|name| (name, false))
                    .chain(self.directories.iter().map(|name| (name, true)))
                {
                    let Some(relative) = entry
                        .strip_prefix(&prefix)
                        .filter(|name| !name.is_empty())
                    else {
                        continue;
                    };
                    let (child, directory) = relative
                        .split_once('/')
                        .map_or((relative, directory), |(child, _)| {
                            (child, true)
                        });
                    entries.insert(child.to_string(), directory);
                }
                serde_json::to_value(entries.into_iter().collect::<Vec<_>>())?
            }
            Operation::Rename => {
                let destination = text(request, "destination")?;
                if let Some(entry) = self.entries.remove(name) {
                    self.mkdir(layout::parent(destination));
                    self.entries.insert(destination.to_string(), entry);
                } else {
                    if !self.directories.contains(name) {
                        return Err(ErrorKind::NotFound.into());
                    }
                    let prefix = format!("{name}/");
                    let names = self
                        .entries
                        .keys()
                        .filter(|entry| entry.starts_with(&prefix))
                        .cloned()
                        .collect::<Vec<_>>();
                    for entry in names {
                        if let Some(value) = self.entries.remove(&entry) {
                            self.entries.insert(
                                format!(
                                    "{destination}/{}",
                                    &entry[prefix.len()..]
                                ),
                                value,
                            );
                        }
                    }
                    let directories = self
                        .directories
                        .iter()
                        .filter(|entry| {
                            *entry == name || entry.starts_with(&prefix)
                        })
                        .cloned()
                        .collect::<Vec<_>>();
                    for directory in directories {
                        self.directories.remove(&directory);
                        self.mkdir(&format!(
                            "{destination}{}",
                            &directory[name.len()..]
                        ));
                    }
                }
                Value::Null
            }
            Operation::Delete => {
                if let Some(expected) = request["expected"].as_str() {
                    let entry =
                        self.entries.get(name).ok_or(ErrorKind::NotFound)?;
                    if entry.object != expected {
                        return Err(ErrorKind::ResourceBusy.into());
                    }
                }
                if self.entries.remove(name).is_none() {
                    if !self.directories.remove(name) {
                        return Err(ErrorKind::NotFound.into());
                    }
                    let prefix = format!("{name}/");
                    self.entries.retain(|entry, _| !entry.starts_with(&prefix));
                    self.directories
                        .retain(|entry| !entry.starts_with(&prefix));
                }
                Value::Null
            }
            Operation::Collect => json!({"objects":0,"bytes":0,
                "referenced":self.entries.values()
                    .map(|entry| &entry.object).collect::<BTreeSet<_>>().len()}),
            Operation::Close => Value::Null,
        };
        Ok(Reply {
            value,
            data: contents,
        })
    }
}

fn text<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
    value[field]
        .as_str()
        .ok_or_else(|| ErrorKind::InvalidData.into())
}

pub(crate) fn row(name: &str, reply: Reply) -> Result<table::Row> {
    Ok(table::Row {
        name: name.to_string(),
        algorithm: object::ALGORITHM.to_string(),
        object: text(&reply.value, "object")?.to_string(),
        size: reply.value["size"].as_u64().ok_or(ErrorKind::InvalidData)?,
        created: reply.value["created"]
            .as_i64()
            .ok_or(ErrorKind::InvalidData)?,
        modified: reply.value["modified"]
            .as_i64()
            .ok_or(ErrorKind::InvalidData)?,
        contents: Some(reply.data),
    })
}

async fn run(requests: TypedPipe2<Request>) -> Result<()> {
    let mut state = State::default();
    state.mkdir("");
    let result = async {
        loop {
            let request = requests.rx.next().await?;
            let operation =
                serde_json::from_slice::<Value>(&request.operation)?;
            let close = operation["operation"] == Operation::Close.name();
            let result = state
                .execute(
                    &operation,
                    request.data,
                    clock::micros().await?.div_euclid(1000),
                )
                .and_then(|reply| {
                    Ok(Answer {
                        value: serde_json::to_vec(&reply.value)?,
                        data: reply.data,
                    })
                });
            if let Err(error) = request.complete.send(result).await {
                ::wasm_direct_core::tracing::warn!(
                    "failed to send a completion: {error}"
                );
            }
            if let Err(error) = request.complete.close().await {
                ::wasm_direct_core::tracing::warn!(
                    "failed to close a completion channel: {error}"
                );
            }
            if close {
                return Ok(());
            }
        }
    }
    .await;
    let read = requests.rx.close().await;
    let write = requests.tx.close().await;
    result.and(read).and(write)
}

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고, 예외는
// 없다."
pub(crate) async fn import(
    fs: Filesystem,
    source: &str,
    name: &str,
    skip: &[&str],
    remove: bool,
) -> Result<Value> {
    let mut pending = vec![(source.to_string(), name.to_string(), false)];
    let mut files = 0u64;
    let mut bytes = 0u64;
    let mut skipped = 0u64;
    while let Some((source, name, visited)) = pending.pop() {
        let path = layout::path(&source)?;
        if visited {
            builtins::fs::rmdir(&path).await?;
            continue;
        }
        let metadata = builtins::fs::statx(&path).await?;
        if metadata.is_dir() {
            fs.mkdir(&name).await?;
            if remove {
                pending.push((source.clone(), name.clone(), true));
            }
            layout::list(&source, |child, directory, file| {
                if matches!(child, "." | "..") || !directory && !file {
                    return;
                }
                if skip.iter().any(|pattern| {
                    pattern.strip_prefix('*').map_or_else(
                        || {
                            pattern
                                .strip_suffix('*')
                                .map_or(child == *pattern, |prefix| {
                                    child.starts_with(prefix)
                                })
                        },
                        |suffix| child.ends_with(suffix),
                    )
                }) {
                    skipped += 1;
                    return;
                }
                let child_name = if name.is_empty() {
                    child.to_string()
                } else {
                    format!("{name}/{child}")
                };
                pending.push((format!("{source}/{child}"), child_name, false));
            })
            .await?;
        } else {
            let contents = host::read_host(
                &source,
                metadata.size.max(crate::consts::host::DRAIN),
            )
            .await?;
            fs.write(&name, &contents).await?;
            files += 1;
            bytes += contents.len() as u64;
            if remove {
                builtins::fs::unlink(&path).await?;
            }
        }
    }
    Ok(json!({"files":files,"bytes":bytes,"skipped":skipped}))
}

pub(crate) async fn export(
    fs: Filesystem,
    name: &str,
    destination: &str,
) -> Result<Value> {
    let mut pending = vec![(name.to_string(), destination.to_string())];
    let mut files = 0u64;
    let mut bytes = 0u64;
    while let Some((name, destination)) = pending.pop() {
        let path = layout::path(&destination)?;
        if fs.is_directory(&name).await? {
            builtins::fs::mkdir(&path, consts::memory::DIRECTORY_MODE, true)
                .await?;
            for (child, _) in fs.entries(&name).await? {
                let source = if name.is_empty() {
                    child.clone()
                } else {
                    format!("{name}/{child}")
                };
                pending.push((source, format!("{destination}/{child}")));
            }
        } else {
            let contents = fs.read(&name).await?;
            if let Some(parent) = path.parent() {
                builtins::fs::mkdir(
                    &layout::path(parent)?,
                    consts::memory::DIRECTORY_MODE,
                    true,
                )
                .await?;
            }
            let file = File::open(
                &path,
                FileOptions::default().write_only().create().truncate(),
            )
            .await?;
            let written = async {
                let mut offset = 0usize;
                while offset < contents.len() {
                    let count = file
                        .write_to(offset as i64, &contents[offset..])
                        .await? as usize;
                    if count == 0 {
                        bail!(WriteZero, "memory export write");
                    }
                    offset += count;
                }
                file.flush().await
            }
            .await;
            written.and(file.close().await)?;
            files += 1;
            bytes += contents.len() as u64;
        }
    }
    Ok(json!({"files":files,"bytes":bytes}))
}

/// An operation of the resident.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Operation {
    Read,
    Object,
    Write,
    Batch,
    Mkdir,
    Directory,
    List,
    Rename,
    Delete,
    Collect,
    Close,
}

impl Operation {
    /// The text of the operation.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Object => "object",
            Self::Write => "write",
            Self::Batch => "batch",
            Self::Mkdir => "mkdir",
            Self::Directory => "directory",
            Self::List => "list",
            Self::Rename => "rename",
            Self::Delete => "delete",
            Self::Collect => "collect",
            Self::Close => "close",
        }
    }

    /// The operation `text` names.
    fn of(text: &str) -> Option<Self> {
        match text {
            "read" => Some(Self::Read),
            "object" => Some(Self::Object),
            "write" => Some(Self::Write),
            "batch" => Some(Self::Batch),
            "mkdir" => Some(Self::Mkdir),
            "directory" => Some(Self::Directory),
            "list" => Some(Self::List),
            "rename" => Some(Self::Rename),
            "delete" => Some(Self::Delete),
            "collect" => Some(Self::Collect),
            "close" => Some(Self::Close),
            _ => None,
        }
    }
}
