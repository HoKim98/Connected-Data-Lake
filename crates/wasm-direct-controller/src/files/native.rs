//! Directory metadata submitted through core's filesystem operations.

use alloc::{format, vec::Vec};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, OwnedFd},
    fs::{FileOptions, FileType},
    futures::{TryStreamExt, future::join_all},
    path::PathBuf,
    result::Result,
};

use super::{consts::METADATA_BATCH, listing::Entry};

pub(super) async fn list(
    directory: &PathBuf,
    with_metadata: bool,
) -> Result<Vec<Entry>> {
    let directory = Directory::open(directory).await?;
    let result = list_inner(&directory.path, with_metadata).await;
    let closed = directory.close().await;
    let entries = result?;
    closed?;
    Ok(entries)
}

async fn list_inner(
    directory: &PathBuf,
    with_metadata: bool,
) -> Result<Vec<Entry>> {
    let mut listing = builtins::fs_stream::listdir(directory).await?;
    let mut entries = Vec::new();
    while let Some(entry) = listing.try_next().await? {
        let name = entry.name().map_err(|_| ErrorKind::InvalidData)?;
        let name = name.to_str().map_err(|_| ErrorKind::InvalidData)?;
        if matches!(name, "." | "..") || entry.is_symlink() {
            continue;
        }
        let unknown = matches!(entry.ty(), FileType::Unsupported);
        entries.push((
            Entry {
                name: name.into(),
                directory: entry.is_dir(),
                size: None,
                modified: None,
            },
            with_metadata || unknown,
        ));
    }
    // Small join batches retain the native work's waker. Consume each
    // completion before reusing the entries or applying the global order.
    for entries in entries.chunks_mut(METADATA_BATCH) {
        join_all(
            entries
                .iter_mut()
                .filter(|(_, required)| *required)
                .map(|(entry, _)| metadata(directory, entry, true)),
        )
        .await;
    }
    Ok(entries.into_iter().map(|(entry, _)| entry).collect())
}

pub(super) async fn complete(
    directory: &PathBuf,
    entries: &mut [Entry],
) -> Result<()> {
    let directory = Directory::open(directory).await?;
    for entries in entries.chunks_mut(METADATA_BATCH) {
        join_all(
            entries
                .iter_mut()
                .filter(|entry| entry.size.is_none())
                .map(|entry| metadata(&directory.path, entry, false)),
        )
        .await;
    }
    directory.close().await
}

// 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬 장치에 대한 벤치마킹 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게 최대한 낼 수 있어야 한다."
// Anchor a directory once. Its children then use the same descriptor instead
// of repeating every ancestor lookup through the remote mount.
struct Directory {
    path: PathBuf,
    #[cfg(target_os = "linux")]
    fd: OwnedFd,
}

impl Directory {
    async fn open(path: &PathBuf) -> Result<Self> {
        cfg_select! {
            target_os = "linux" => {
                let fd = builtins::fs::open_file(
                    path,
                    FileOptions::default().read_only().directory(),
                )
                .await?;
                let path = PathBuf::try_from(format!(
                    "/proc/self/fd/{}",
                    fd.as_raw_fd()
                ))?;
                Ok(Self { path, fd })
            }
            _ => Ok(Self { path: path.clone() }),
        }
    }

    async fn close(self) -> Result<()> {
        #[cfg(target_os = "linux")]
        self.fd.close().await?;
        Ok(())
    }
}

async fn metadata(directory: &PathBuf, entry: &mut Entry, update_type: bool) {
    // A locked or removed child retains its name and known type.
    let Ok(metadata) = builtins::fs::statx(&directory.join(&entry.name)).await
    else {
        return;
    };
    if update_type {
        entry.directory = matches!(metadata.ty(), FileType::Directory);
    }
    entry.size = Some(metadata.size);
    entry.modified = metadata
        .last_modified()
        .ok()
        .map(|time| time.as_millisecond())
        .filter(|&time| time >= 0);
}
