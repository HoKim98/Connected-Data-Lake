//! Native catalog operations on the existing filesystem submission queues.
//! A native mount retains its source root for its complete queue session.
use super::{Location, native_path};
mod consts;

use alloc::{collections::BTreeMap, vec::Vec};
use consts::*;
use serde_json::{Value, json};
use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind, bail},
    fd::{AsRawFd, RawFd},
    fs::{File, FileMetadata, FileOptions, FileType},
    path::PathBuf,
    pipe::TypedTx,
    result::Result,
    runtime::spawn_local,
};
use wasm_direct_fs_driver::{
    filesystem::{Metadata, WriteResult},
    remote::Command,
};
use wasm_direct_fs_websocket::{Reply, wire::MAX_DATA};

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이
// 해당 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는
// 식으로 작업 큐를 구성해 처리해야 한다."
pub(crate) struct Queue {
    requests: TypedTx<Request>,
    virtual_filesystem: bool,
}

enum Request {
    Execute {
        metadata: Value,
        data: Vec<u8>,
        completion: TypedTx<Result<Reply>>,
    },
    Close {
        completion: TypedTx<Result<()>>,
    },
}

struct Owner {
    source: Location,
    store: Option<wasm_direct_fs::Filesystem>,
    root: PathBuf,
    dirty: BTreeMap<(u64, u128), Written>,
}

struct Written {
    file: File,
    dirty: bool,
}

impl Queue {
    pub(super) async fn new(
        source: Location,
        store: Option<wasm_direct_fs::Filesystem>,
    ) -> Result<Self> {
        let virtual_filesystem = store.is_some();
        let mut owner = Owner {
            root: native_path(&source.root)?,
            source,
            store,
            dirty: BTreeMap::new(),
        };
        let requests = builtins::pipe::pipe2(REQUEST_DEPTH).await?;
        spawn_local(async move {
            // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
            while let Ok(request) = requests.rx.next().await {
                match request {
                    Request::Execute {
                        metadata,
                        data,
                        completion,
                    } => {
                        let result = owner.execute(&metadata, &data).await;
                        let _ = completion.send(result).await;
                        let _ = completion.close().await;
                    }
                    Request::Close { completion } => {
                        let result = owner.flush().await;
                        let closed = requests.rx.close().await;
                        let _ = completion.send(result.and(closed)).await;
                        let _ = completion.close().await;
                        return;
                    }
                }
            }
            let _ = owner.flush().await;
            let _ = requests.rx.close().await;
        });
        Ok(Self {
            requests: requests.tx,
            virtual_filesystem,
        })
    }

    pub(crate) fn is_virtual(&self) -> bool {
        self.virtual_filesystem
    }

    pub(crate) async fn execute(
        &self,
        metadata: &Value,
        data: &[u8],
    ) -> Result<Reply> {
        let completion = builtins::pipe::pipe2(REPLY_DEPTH).await?;
        self.requests
            .send(Request::Execute {
                metadata: metadata.clone(),
                data: data.to_vec(),
                completion: completion.tx,
            })
            .await?;
        let result = completion.rx.next().await?;
        completion.rx.close().await?;
        result
    }

    pub(crate) async fn close(&self) -> Result<()> {
        let completion = builtins::pipe::pipe2(REPLY_DEPTH).await?;
        self.requests
            .send(Request::Close {
                completion: completion.tx,
            })
            .await?;
        let result = completion.rx.next().await?;
        completion.rx.close().await?;
        result
    }
}

impl Owner {
    // 교시: "사용자는 컨트롤러를 설치하는 것으로, 해당 PC 의 모든 권한을
    // 제공하는 것에 동의한 것이다."
    // 교시: "여기서 성능이란 대역폭과 지연시간을 의미한다."
    // The session already owns this source. Native filesystem operations
    // resolve its relative names and links under the installed controller.
    fn path(&self, path: &str) -> Result<PathBuf> {
        Ok(self.root.join(super::name(path)?))
    }

    async fn writer(&mut self, path: &PathBuf) -> Result<&mut Written> {
        // Native file identity survives aliases and renames. This task is
        // the sole owner of the retained descriptors and their writes.
        #[cfg(windows)]
        {
            let identity = identity_at(path).await?;
            if self.dirty.contains_key(&identity) {
                return Ok(self.dirty.get_mut(&identity).unwrap());
            }
        }
        let file =
            File::open(path, FileOptions::default().read_write()).await?;
        let identity = match identity(file.as_raw_fd()) {
            Ok(identity) => identity,
            Err(error) => {
                let _ = file.close().await;
                return Err(error);
            }
        };
        if self.dirty.contains_key(&identity) {
            file.close().await?;
        } else {
            self.dirty.insert(identity, Written { file, dirty: false });
        }
        Ok(self.dirty.get_mut(&identity).unwrap())
    }

    async fn flush(&mut self) -> Result<()> {
        let mut result = Ok(());
        for (identity, mut written) in core::mem::take(&mut self.dirty) {
            if written.dirty {
                if let Err(error) = written.file.flush().await {
                    self.dirty.insert(identity, written);
                    result = Err(error);
                    continue;
                }
                written.dirty = false;
            }
            if let Err(error) = written.file.close().await {
                result = Err(error);
            }
        }
        result
    }

    // 교시: "Windows/Linux 에서의 마운트 빨리 구현해라."
    // 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만
    // 허용하고, 예외는 없다."
    async fn execute(&mut self, request: &Value, data: &[u8]) -> Result<Reply> {
        let source = &self.source;
        if let Some(store) = self.store {
            let filesystem =
                wasm_direct_fs_driver::filesystem::Filesystem::from_store(
                    store,
                    source.read_only,
                );
            return wasm_direct_fs_driver::remote::execute(
                &filesystem,
                request,
                data,
            )
            .await;
        }
        // 교시: "직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
        #[cfg(feature = "lifecycle-trace")]
        let started = crate::telemetry::now();
        let result = self.execute_inner(request, data).await;
        #[cfg(feature = "lifecycle-trace")]
        trace(request, &result, started).await;
        result
    }

    async fn execute_inner(
        &mut self,
        request: &Value,
        data: &[u8],
    ) -> Result<Reply> {
        let source = &self.source;
        let command: Command = serde_json::from_value(request.clone())?;
        if data.len() > MAX_DATA
            || !data.is_empty() && !matches!(&command, Command::Write { .. })
        {
            return Err(ErrorKind::InvalidInput.into());
        }
        if source.read_only
            && matches!(
                &command,
                Command::Create { .. }
                    | Command::Write { .. }
                    | Command::Mkdir { .. }
                    | Command::Remove { .. }
                    | Command::Rename { .. }
            )
        {
            return Err(ErrorKind::ReadOnlyFilesystem.into());
        }
        let mut bytes = Vec::new();
        let metadata = match command {
            Command::Stat { path } => {
                let path = self.path(&path)?;
                #[cfg(windows)]
                let metadata = super::windows::metadata(&path).await?;
                #[cfg(not(windows))]
                let metadata = {
                    let stat = builtins::fs::statx(&path).await?;
                    if !matches!(
                        stat.ty(),
                        FileType::File | FileType::Directory
                    ) {
                        bail!(
                            PermissionDenied,
                            "the exported entry is not a file or directory"
                        );
                    }
                    Metadata {
                        directory: matches!(stat.ty(), FileType::Directory),
                        size: stat.size,
                        created_ms: 0,
                        modified_ms: stat.last_modified()?.as_millisecond(),
                    }
                };
                serde_json::to_value(metadata)?
            }
            #[cfg(windows)]
            Command::Reparse { path } => {
                // 교시: "마운트 드라이버는 NVMe-over-WebSocket,
                // FS-over-WebSocket 만 허용하고, 예외는 없다."
                bytes =
                    crate::platform::path::reparse(&self.path(&path)?).await?;
                Value::Null
            }
            Command::List { path, offset } => {
                let path = self.path(&path)?;
                // 교시: "파일시스템이든 파일 목록이든 뭐든 로드 분명 즉각
                // 하라고 했을텐데?" Native directory
                // enumeration carries the metadata needed by
                // the mounted directory; no second
                // open is required per entry.
                #[cfg(windows)]
                let mut entries = super::windows::entries(&path).await?;
                #[cfg(not(windows))]
                let mut entries = super::native::list(&path, true)
                    .await?
                    .into_iter()
                    .map(|entry| {
                        (
                            entry.name,
                            Metadata {
                                directory: entry.directory,
                                size: entry.size.unwrap_or(0),
                                created_ms: 0,
                                modified_ms: entry.modified.unwrap_or(0),
                            },
                        )
                    })
                    .collect::<Vec<_>>();
                entries.sort_by(|left, right| left.0.cmp(&right.0));
                let total = entries.len();
                let entries = entries
                    .into_iter()
                    .skip(offset)
                    .take(LIST_PAGE)
                    .collect::<Vec<_>>();
                let next = (offset.saturating_add(entries.len()) < total)
                    .then_some(offset + entries.len());
                json!({"entries":entries,"next":next})
            }
            Command::Read {
                path,
                offset,
                length,
            } => {
                if length > MAX_DATA as u64 {
                    bail!(
                        InvalidInput,
                        "filesystem read exceeds its queue limit"
                    );
                }
                let path = self.path(&path)?;
                let file =
                    File::open(&path, FileOptions::default().read_only())
                        .await?;
                let answer = async {
                    if !matches!(file.metadata.ty(), FileType::File) {
                        bail!(
                            PermissionDenied,
                            "the exported entry is not a regular file"
                        );
                    }
                    let offset = i64::try_from(offset)
                        .map_err(|_| ErrorKind::InvalidInput)?;
                    // 교시: "모든 권한과 기능이 콘솔에서 제어할 수 있어야
                    // 하며"
                    // fs::File::read_buf uses the size captured at open.
                    // Native streams and growing files complete at their
                    // current EOF, so submit the requested range directly.
                    builtins::pipe::pread(
                        file.as_raw_fd(),
                        offset,
                        &mut bytes,
                        length,
                        false,
                    )
                    .await
                }
                .await;
                let closed = file.close().await;
                answer?;
                closed?;
                Value::Null
            }
            Command::Capacity => json!([
                source.total_bytes.unwrap_or(0),
                source.available_bytes.unwrap_or(0)
            ]),
            Command::Create { path } => {
                let path = self.path(&path)?;
                let file = File::open(
                    &path,
                    FileOptions::default().read_write().create(),
                )
                .await?;
                file.close().await?;
                Value::Null
            }
            Command::Write {
                path,
                options,
                length,
            } => {
                let path = self.path(&path)?;
                let held = self.writer(&path).await?;
                held.dirty = true;
                let file = &held.file;
                let result = async {
                    // The queue task owns append offsets and constrained
                    // writes.
                    let size = if options.append || options.constrained {
                        metadata(file, &path).await?.size
                    } else {
                        0
                    };
                    let offset =
                        if options.append { size } else { options.offset };
                    let data = if options.constrained {
                        &data[..data
                            .len()
                            .min(size.saturating_sub(offset) as usize)]
                    } else {
                        data
                    };
                    let count = if data.is_empty() {
                        0
                    } else {
                        file.write_to(
                            i64::try_from(offset)
                                .map_err(|_| ErrorKind::InvalidInput)?,
                            data,
                        )
                        .await?
                    };
                    if let Some(length) = length {
                        resize(file.as_raw_fd(), length)?;
                    }
                    Ok::<_, Error>(count)
                }
                .await;
                let count = result?;
                // 교시: "여기서 성능이란 대역폭과 지연시간을 의미한다."
                let stat = metadata(file, &path).await?;
                serde_json::to_value(WriteResult {
                    written: count as usize,
                    metadata: Metadata {
                        directory: false,
                        size: stat.size,
                        created_ms: 0,
                        modified_ms: stat.last_modified()?.as_millisecond(),
                        #[cfg(windows)]
                        reparse_tag: None,
                    },
                })?
            }
            Command::Mkdir { path } => {
                let path = self.path(&path)?;
                builtins::fs::mkdir(&path, DIRECTORY, false).await?;
                Value::Null
            }
            Command::Remove { path, directory } => {
                let path = self.path(&path)?;
                if directory {
                    builtins::fs::rmdir(&path).await?;
                } else {
                    builtins::fs::unlink(&path).await?;
                }
                Value::Null
            }
            Command::Rename { path, destination } => {
                let from = self.path(&path)?;
                let to = self.path(&destination)?;
                builtins::fs::rename(&from, &to).await?;
                Value::Null
            }
            Command::Sync => {
                self.flush().await?;
                Value::Null
            }
        };
        Ok(Reply {
            metadata,
            data: bytes,
        })
    }
}

// 교시: "여기서 성능이란 대역폭과 지연시간을 의미한다."
// core::edma::windows::fs::metadata_handle reads the retained file directly.
// The write completion must describe that file even if its name changed.
async fn metadata(file: &File, path: &PathBuf) -> Result<FileMetadata> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::*;

        let _ = path;
        let handle = core::ptr::without_provenance_mut(
            file.as_raw_fd().cast_unsigned() as usize,
        );
        let mut stat =
            core::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
        // SAFETY: the caller retains this file and the output has its ABI.
        if unsafe { GetFileInformationByHandle(handle, stat.as_mut_ptr()) } == 0
        {
            return Err(Error::last_os_error());
        }
        Ok(unsafe { stat.assume_init_ref() }.into())
    }
    #[cfg(not(windows))]
    {
        let _ = file;
        builtins::fs::statx(path).await
    }
}

// 교시: "여기서 성능이란 대역폭과 지연시간을 의미한다."
// Copy the metadata-only open used by platform::path::windows. No data
// access is requested while locating an already-owned native writer.
#[cfg(windows)]
async fn identity_at(path: &PathBuf) -> Result<(u64, u128)> {
    use wasm_direct_core::fd::{FromRawFd, OwnedFd};
    use windows_sys::Win32::{Foundation::*, Storage::FileSystem::*};

    let path: Vec<u16> = path.encode_utf16().chain([0]).collect();
    // SAFETY: the terminated path remains live through CreateFileW.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            core::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            core::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(Error::last_os_error());
    }
    let fd = i32::try_from(handle.addr())
        .map_err(|_| ErrorKind::InvalidInput.into())
        .and_then(|fd| unsafe { OwnedFd::from_raw_fd(fd) });
    let fd = match fd {
        Ok(fd) => fd,
        Err(error) => {
            unsafe { CloseHandle(handle) };
            return Err(error);
        }
    };
    let result = identity(fd.as_raw_fd());
    let closed = fd.close().await;
    let identity = result?;
    closed?;
    Ok(identity)
}

// 교시: "여기서 성능이란 대역폭과 지연시간을 의미한다."
// Descriptor deduplication uses the native file identity, so renamed files
// retain the same pending durability operation.
fn identity(fd: RawFd) -> Result<(u64, u128)> {
    #[cfg(unix)]
    {
        let mut stat = core::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: this descriptor is owned until its flush completes.
        if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
            return Err(Error::last_os_error());
        }
        let stat = unsafe { stat.assume_init() };
        Ok((stat.st_dev as u64, stat.st_ino as u128))
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::*;
        let handle =
            core::ptr::without_provenance_mut(fd.cast_unsigned() as usize);
        let mut information = core::mem::MaybeUninit::<FILE_ID_INFO>::uninit();
        // SAFETY: the native file remains open and the output has the exact
        // FILE_ID_INFO ABI required by GetFileInformationByHandleEx.
        if unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileIdInfo,
                information.as_mut_ptr().cast(),
                size_of::<FILE_ID_INFO>() as u32,
            )
        } == 0
        {
            return Err(Error::last_os_error());
        }
        let information = unsafe { information.assume_init() };
        Ok((
            information.VolumeSerialNumber,
            u128::from_le_bytes(information.FileId.Identifier),
        ))
    }
}

#[cfg(feature = "lifecycle-trace")]
async fn trace(request: &Value, result: &Result<Reply>, started: Option<u64>) {
    let elapsed = started.zip(crate::telemetry::now()).map(|(start, end)| {
        end.saturating_sub(start) / NANOSECONDS_PER_MICROSECOND
    });
    let message = alloc::format!(
        "filesystem queue: {} {} {} us={elapsed:?} error={:?}\n",
        if result.is_ok() { "complete" } else { "error" },
        request["command"].as_str().unwrap_or_default(),
        request["path"].as_str().unwrap_or_default(),
        result.as_ref().err(),
    );
    let _ = builtins::pipe::write(
        message.as_bytes(),
        STDERR,
        message.len() as u64,
        false,
    )
    .await;
}

// 교시: "Windows/Linux 에서의 마운트 빨리 구현해라."
// Set the native EOF without replacing the inode that applications hold open.
fn resize(fd: RawFd, length: u64) -> Result<()> {
    let length = i64::try_from(length).map_err(|_| ErrorKind::InvalidInput)?;
    #[cfg(unix)]
    {
        // SAFETY: the caller retains the open file through this operation.
        if unsafe { libc::ftruncate(fd, length) } != 0 {
            return Err(Error::last_os_error());
        }
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::*;
        let handle =
            core::ptr::without_provenance_mut(fd.cast_unsigned() as usize);
        // SAFETY: core owns this native handle. Set EOF on that same locked
        // file without reopening the pathname or transferring ownership.
        unsafe {
            let eof = FILE_END_OF_FILE_INFO { EndOfFile: length };
            let result = SetFileInformationByHandle(
                handle,
                FileEndOfFileInfo,
                (&eof as *const FILE_END_OF_FILE_INFO).cast(),
                size_of::<FILE_END_OF_FILE_INFO>() as u32,
            );
            if result == 0 {
                return Err(Error::last_os_error());
            }
        }
    }
    Ok(())
}
