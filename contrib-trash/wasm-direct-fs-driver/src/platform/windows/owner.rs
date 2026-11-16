//! One core task owns the native mount's open files and directory cursors.
use super::{Filesystem, Metadata, consts::*};
use alloc::{boxed::Box, collections::BTreeMap, string::String, vec::Vec};
use core::{future::Future, pin::Pin};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    fd::RawFd,
    pipe::{TypedRx, TypedTx},
    result::Result,
    runtime::spawn_local,
    thread::pool::ThreadArgs,
};

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이
// 해당 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는
// 식으로 작업 큐를 구성해 처리해야 한다."
pub(super) type Action = Box<
    dyn for<'a> FnOnce(&'a mut Owner) -> Pin<Box<dyn Future<Output = ()> + 'a>>
        + Send
        + Sync,
>;

pub(super) struct Start {
    pub filesystem: Filesystem,
    pub requests: TypedRx<Option<Action>>,
    pub shutdown: TypedTx<bool, RawFd>,
}

pub(super) struct Entry {
    pub path: String,
    pub directory: bool,
    pub reparse: bool,
    pub written: bool,
    pub entries: Vec<(String, Metadata)>,
}

pub(super) struct Owner {
    pub filesystem: Filesystem,
    pub shutdown: TypedTx<bool, RawFd>,
    pub entries: BTreeMap<u64, Entry>,
    next: u64,
}

impl Owner {
    pub fn entry(&self, id: u64) -> Result<&Entry> {
        self.entries.get(&id).ok_or(ErrorKind::NotFound.into())
    }

    pub fn entry_mut(&mut self, id: u64) -> Result<&mut Entry> {
        self.entries.get_mut(&id).ok_or(ErrorKind::NotFound.into())
    }

    pub async fn open(&mut self, path: String) -> Result<(u64, Metadata)> {
        let metadata = self.filesystem.metadata(&path).await?;
        let id = self.next;
        self.next = id
            .checked_add(FILE_INCREMENT)
            .ok_or(ErrorKind::OutOfMemory)?;
        self.entries.insert(
            id,
            Entry {
                path,
                directory: metadata.directory,
                reparse: metadata.reparse_tag.is_some(),
                written: false,
                entries: Vec::new(),
            },
        );
        Ok((id, metadata))
    }

    pub async fn rename(
        &mut self,
        id: u64,
        new: String,
        replace: bool,
    ) -> Result<()> {
        let old = self.entry(id)?.path.clone();
        if !replace && self.filesystem.metadata(&new).await.is_ok() {
            bail!(AlreadyExists, "destination already exists");
        }
        self.filesystem.rename(&old, &new).await?;
        // 교시: "모든 권한과 기능이 콘솔에서 제어할 수 있어야 하며"
        // Every open descriptor follows the renamed file or directory.
        for entry in self.entries.values_mut() {
            if entry.path == old {
                entry.path = new.clone();
            } else if let Some(child) = entry
                .path
                .strip_prefix(&old)
                .and_then(|path| path.strip_prefix('/'))
            {
                entry.path = alloc::format!("{new}/{child}");
            }
        }
        Ok(())
    }

    pub async fn list(
        &mut self,
        id: u64,
        reset: bool,
        marker: Option<Vec<u16>>,
    ) -> Result<Vec<(String, Metadata)>> {
        if reset {
            let name = self.entry(id)?.path.clone();
            let mut entries = Vec::new();
            if !name.is_empty() {
                let parent = name.rsplit_once('/').map_or("", |(path, _)| path);
                for (child, path) in [(".", name.as_str()), ("..", parent)] {
                    entries.push((
                        child.into(),
                        self.filesystem.metadata(path).await?,
                    ));
                }
            }
            entries.extend(self.filesystem.read_directory(&name).await?);
            entries.sort_by(|left, right| {
                left.0.encode_utf16().cmp(right.0.encode_utf16())
            });
            self.entry_mut(id)?.entries = entries;
        }
        Ok(self
            .entry(id)?
            .entries
            .iter()
            .filter(|(name, _)| {
                marker.as_ref().is_none_or(|marker| {
                    name.encode_utf16().cmp(marker.iter().copied()).is_gt()
                })
            })
            .cloned()
            .collect())
    }
}

pub(super) async fn run(args: ThreadArgs<Start>) -> Result<()> {
    let Start {
        filesystem,
        requests,
        shutdown,
    } = args.signal.next().await?;
    let finished = builtins::pipe::pipe2(REPLY_DEPTH).await?;
    spawn_local(async move {
        let mut owner = Owner {
            filesystem,
            shutdown,
            entries: BTreeMap::new(),
            next: FIRST_FILE,
        };
        let result = async {
            // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
            while let Some(action) = requests.next().await? {
                action(&mut owner).await;
            }
            // 교시: "이동식 장치와 같은 상태여야 한다."
            owner.filesystem.flush().await?;
            Ok::<(), wasm_direct_core::error::Error>(())
        }
        .await;
        let closed = requests.close().await;
        let _ = finished.tx.send(result.and(closed)).await;
        let _ = finished.tx.close().await;
    });
    let result = finished.rx.next().await?;
    finished.rx.close().await?;
    args.signal.close().await?;
    result
}
