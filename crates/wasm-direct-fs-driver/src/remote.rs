//! Native filesystem commands carried by the existing FS-over-WebSocket queues.
use crate::filesystem::{
    Filesystem as Local, Metadata, WriteOptions, WriteResult,
};
use alloc::{string::String, vec::Vec};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};
use wasm_direct_fs_websocket::{Reply, wire::MAX_DATA};

// 교시: "여기서 성능이란 대역폭과 지연시간을 의미한다."
cfg_select! {
    windows => {
        pub use wasm_direct_fs_websocket::host::Remote;
    }
    unix => {
        pub use wasm_direct_fs_websocket::host::local::Remote;
    }
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "command", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Command {
    Stat {
        path: String,
    },
    // 교시: "파일시스템과 파일 목록의 접근 실패를 해결하라."
    #[cfg(windows)]
    Reparse {
        path: String,
    },
    List {
        path: String,
        offset: usize,
    },
    Read {
        path: String,
        offset: u64,
        length: u64,
    },
    // 교시: "당연히 브라우저에서 '마운트'를 누르고 읽기/쓰기가 잘 작동되는지
    // 검증해야 하며"
    // The creator's permission bits travel with the new file.
    Create {
        path: String,
        mode: u32,
    },
    Write {
        path: String,
        options: WriteOptions,
        length: Option<u64>,
    },
    Mkdir {
        path: String,
    },
    Remove {
        path: String,
        directory: bool,
    },
    Rename {
        path: String,
        destination: String,
    },
    Sync,
    Capacity,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Listing {
    entries: Vec<(String, Metadata)>,
    next: Option<usize>,
}

/// A connection already bound to its filesystem by the authenticated peer.
#[derive(Clone)]
pub struct Filesystem {
    remote: Remote,
}

impl Filesystem {
    pub fn new(remote: Remote) -> Self {
        Self { remote }
    }

    async fn execute<T: DeserializeOwned>(
        &self,
        command: Command,
        bytes: &[u8],
    ) -> Result<T> {
        let metadata = serde_json::to_value(command)?;
        let result = self.remote.execute(&metadata, bytes).await?;
        Ok(serde_json::from_value(result.metadata)?)
    }

    pub async fn metadata(&self, path: &str) -> Result<Metadata> {
        self.execute(Command::Stat { path: path.into() }, &[]).await
    }

    #[cfg(windows)]
    pub async fn reparse(&self, path: &str) -> Result<Vec<u8>> {
        let command = Command::Reparse { path: path.into() };
        let metadata = serde_json::to_value(command)?;
        Ok(self.remote.execute(&metadata, &[]).await?.data().to_vec())
    }

    // 교시: "파일시스템이든 파일 목록이든 뭐든 로드 분명 즉각 하라고 했을텐데?"
    pub async fn read_directory(
        &self,
        path: &str,
    ) -> Result<Vec<(String, Metadata)>> {
        let mut entries = Vec::new();
        let mut offset = 0;
        loop {
            let page: Listing = self
                .execute(
                    Command::List {
                        path: path.into(),
                        offset,
                    },
                    &[],
                )
                .await?;
            for (name, _) in &page.entries {
                Local::name(name)?;
                if name.is_empty() || name.contains('/') {
                    bail!(
                        InvalidData,
                        "filesystem returned an invalid directory entry"
                    );
                }
            }
            let received = page.entries.len();
            entries.extend(page.entries);
            let Some(next) = page.next else {
                return Ok(entries);
            };
            if received == 0 || next != offset + received {
                bail!(
                    InvalidData,
                    "filesystem directory cursor did not advance"
                );
            }
            offset = next;
        }
    }

    pub async fn read(
        &self,
        path: &str,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        while (bytes.len() as u64) < length {
            let count = (length - bytes.len() as u64).min(MAX_DATA as u64);
            let position = offset
                .checked_add(bytes.len() as u64)
                .ok_or(ErrorKind::InvalidInput)?;
            let metadata = serde_json::to_value(Command::Read {
                path: path.into(),
                offset: position,
                length: count,
            })?;
            let reply = self.remote.execute(&metadata, &[]).await?;
            if reply.data().len() as u64 > count {
                bail!(
                    InvalidData,
                    "filesystem read exceeds the requested length"
                );
            }
            let received = reply.data().len() as u64;
            bytes.extend_from_slice(reply.data());
            if received < count {
                break;
            }
        }
        Ok(bytes)
    }

    pub async fn create(&self, path: &str, mode: u32) -> Result<()> {
        self.execute(
            Command::Create {
                path: path.into(),
                mode,
            },
            &[],
        )
        .await
    }

    pub async fn replace(
        &self,
        path: &str,
        options: WriteOptions,
        bytes: &[u8],
        length: Option<u64>,
    ) -> Result<WriteResult> {
        let mut written = 0;
        loop {
            let end = bytes.len().min(written + MAX_DATA);
            let part = &bytes[written..end];
            let options = WriteOptions {
                offset: if options.append {
                    options.offset
                } else {
                    options
                        .offset
                        .checked_add(written as u64)
                        .ok_or(ErrorKind::InvalidInput)?
                },
                ..options
            };
            let result: WriteResult = self
                .execute(
                    Command::Write {
                        path: path.into(),
                        options,
                        length: if end == bytes.len() { length } else { None },
                    },
                    part,
                )
                .await?;
            let count = result.written;
            if count > part.len() {
                bail!(InvalidData, "filesystem write exceeds its payload");
            }
            written += count;
            if count < part.len() || end == bytes.len() {
                return Ok(WriteResult {
                    written,
                    metadata: result.metadata,
                });
            }
        }
    }

    pub async fn mkdir(&self, path: &str) -> Result<()> {
        self.execute(Command::Mkdir { path: path.into() }, &[])
            .await
    }

    pub async fn remove(&self, path: &str, directory: bool) -> Result<()> {
        self.execute(
            Command::Remove {
                path: path.into(),
                directory,
            },
            &[],
        )
        .await
    }

    pub async fn rename(&self, path: &str, destination: &str) -> Result<()> {
        self.execute(
            Command::Rename {
                path: path.into(),
                destination: destination.into(),
            },
            &[],
        )
        .await
    }

    pub async fn flush(&self) -> Result<()> {
        self.execute(Command::Sync, &[]).await
    }

    pub async fn capacity(&self) -> Result<(u64, u64)> {
        self.execute(Command::Capacity, &[]).await
    }
}

/// Called after the controller has resolved and authorized a session's root.
pub async fn execute(
    filesystem: &Local,
    metadata: &Value,
    data: &[u8],
) -> Result<Reply> {
    let command: Command = serde_json::from_value(metadata.clone())?;
    if data.len() > MAX_DATA
        || !data.is_empty() && !matches!(&command, Command::Write { .. })
    {
        bail!(InvalidInput, "invalid native filesystem payload");
    }
    let mut bytes = Vec::new();
    let metadata = match command {
        Command::Stat { path } => {
            serde_json::to_value(filesystem.metadata(&path).await?)?
        }
        #[cfg(windows)]
        Command::Reparse { path } => {
            bytes = filesystem.reparse(&path).await?;
            Value::Null
        }
        Command::List { path, offset } => {
            let mut entries = filesystem.read_directory(&path).await?;
            entries.sort_by(|left, right| left.0.cmp(&right.0));
            let total = entries.len();
            let entries = entries
                .into_iter()
                .skip(offset)
                .take(1000)
                .collect::<Vec<_>>();
            let next = (offset.saturating_add(entries.len()) < total)
                .then_some(offset + entries.len());
            serde_json::to_value(Listing { entries, next })?
        }
        Command::Read {
            path,
            offset,
            length,
        } => {
            if length > MAX_DATA as u64 {
                return Err(ErrorKind::InvalidInput.into());
            }
            bytes = filesystem.read(&path, offset, length).await?;
            Value::Null
        }
        Command::Create { path, mode } => {
            filesystem.create(&path, mode).await?;
            Value::Null
        }
        Command::Write {
            path,
            options,
            length,
        } => {
            json!(filesystem.replace(&path, options, data, length).await?)
        }
        Command::Mkdir { path } => {
            filesystem.mkdir(&path).await?;
            Value::Null
        }
        Command::Remove { path, directory } => {
            filesystem.remove(&path, directory).await?;
            Value::Null
        }
        Command::Rename { path, destination } => {
            filesystem.rename(&path, &destination).await?;
            Value::Null
        }
        Command::Sync => {
            filesystem.flush().await?;
            Value::Null
        }
        Command::Capacity => json!(filesystem.capacity().await?),
    };
    Ok(Reply {
        metadata,
        data: bytes,
    })
}
