//! WinFsp callbacks submit owned commands to the mount's core task.
mod consts;
mod eject;
mod icon;
mod owner;

pub use eject::unmount;

use crate::filesystem::{Filesystem, Metadata, WriteOptions};
use alloc::boxed::Box;
use consts::*;
use core::{ffi::c_void, pin::Pin};
use owner::{Action, Owner, Start};
use wasm_direct_core::{
    RuntimeBuilder, builtins,
    error::{Error, ErrorKind},
    fd::RawFd,
    futures::future::{Either, select},
    pipe::{TypedRx, TypedTx},
    result::Result,
    runtime::LocalRuntime,
    thread::pool::PoolBuilder,
};
use wasm_direct_fs_websocket::host::Lifetime;
use windows_sys::Win32::{
    Foundation::{
        ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_DIR_NOT_EMPTY,
        ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_NAME,
        ERROR_INVALID_PARAMETER, ERROR_IO_DEVICE, ERROR_NOT_A_REPARSE_POINT,
        GetLastError, RtlNtStatusToDosError,
    },
    Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
        FILE_ATTRIBUTE_REPARSE_POINT,
    },
    System::{
        LibraryLoader::LoadLibraryW,
        Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW},
        Threading::{
            FLS_OUT_OF_INDEXES, FlsAlloc, FlsFree, FlsGetValue, FlsSetValue,
        },
    },
};
use winfsp::{
    FspError, U16CStr,
    filesystem::{
        DirInfo, DirMarker, FileInfo, FileSecurity, FileSystemContext,
        OpenFileInfo, VolumeInfo, WideNameInfo,
    },
    host::{FileSystemHost, VolumeParams},
};

struct Host {
    runtime: RuntimeBuilder,
    slot: u32,
    requests: TypedTx<Option<Action>, RawFd>,
}

// 교시: "여기서 성능이란 대역폭과 지연시간을 의미한다."
// WinFsp joins its dispatch threads before dropping Host. Each thread keeps
// the same core runtime through its callbacks and releases it on thread exit.
unsafe extern "system" fn release_runtime(value: *const c_void) {
    if !value.is_null() {
        // SAFETY: FlsSetValue owns this Box; the callback consumes it once.
        unsafe { drop(Box::from_raw(value.cast_mut().cast::<LocalRuntime>())) };
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        // SAFETY: FileSystemHost stopped and joined every dispatch thread.
        unsafe { FlsFree(self.slot) };
    }
}
struct Context {
    id: u64,
}

enum Subject {
    Path(String),
    File(u64),
    Volume,
}

fn fault(error: Error) -> FspError {
    let code = match error.kind() {
        ErrorKind::NotFound => ERROR_FILE_NOT_FOUND,
        ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem => {
            ERROR_ACCESS_DENIED
        }
        ErrorKind::AlreadyExists => ERROR_ALREADY_EXISTS,
        ErrorKind::DirectoryNotEmpty => ERROR_DIR_NOT_EMPTY,
        ErrorKind::InvalidInput | ErrorKind::InvalidData => {
            ERROR_INVALID_PARAMETER
        }
        _ => ERROR_IO_DEVICE,
    };
    FspError::WIN32(code)
}

// 교시: "모든 검증은 실행을 통해 확인환다."
// Preserve the native failure kind when starting the filesystem host.
fn driver_fault(error: impl Into<FspError>) -> Error {
    let code = unsafe { RtlNtStatusToDosError(error.into().to_ntstatus()) };
    Error::from_raw_os_error(code as i32)
}
fn path(name: &U16CStr) -> winfsp::Result<String> {
    let name = name
        .to_string()
        .map_err(|_| FspError::WIN32(ERROR_INVALID_NAME))?
        .replace('\\', "/");
    Filesystem::name(&name).map(str::to_string).map_err(fault)
}
fn file_info(metadata: Metadata) -> FileInfo {
    let timestamp = |millis: i64| {
        u64::try_from(millis)
            .unwrap_or(0)
            .saturating_mul(FILETIME_MILLISECOND)
            .saturating_add(FILETIME_EPOCH)
    };
    FileInfo {
        file_attributes: (if metadata.directory {
            FILE_ATTRIBUTE_DIRECTORY
        } else {
            FILE_ATTRIBUTE_NORMAL
        }) | if metadata.reparse_tag.is_some() {
            FILE_ATTRIBUTE_REPARSE_POINT
        } else {
            0
        },
        reparse_tag: metadata.reparse_tag.unwrap_or_default(),
        file_size: metadata.size,
        allocation_size: metadata.size.next_multiple_of(ALLOCATION_SIZE),
        creation_time: timestamp(metadata.created_ms),
        last_write_time: timestamp(metadata.modified_ms),
        last_access_time: timestamp(metadata.modified_ms),
        change_time: timestamp(metadata.modified_ms),
        ..FileInfo::default()
    }
}

impl Host {
    fn command<F, T>(
        &self,
        operation: &'static str,
        subject: Subject,
        action: F,
    ) -> winfsp::Result<T>
    where
        F: for<'a> FnOnce(
                &'a mut Owner,
            )
                -> Pin<Box<dyn Future<Output = Result<T>> + 'a>>
            + Send
            + Sync
            + 'static,
        T: Send + Sync + Unpin + 'static,
    {
        // 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의
        // 벤치마킹 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게 최대한
        // 낼 수 있어야 하며, 여기서 성능이란 대역폭과 지연시간을 의미한다."
        // SAFETY: FLS returns only this dispatch thread's runtime. The host
        // outlives the callback; no runtime crosses a dispatch thread.
        let mut runtime =
            unsafe { FlsGetValue(self.slot) }.cast::<LocalRuntime>();
        if runtime.is_null() {
            runtime = Box::into_raw(Box::new(
                self.runtime.clone().build_local().map_err(fault)?,
            ));
            if unsafe { FlsSetValue(self.slot, runtime.cast()) } == 0 {
                let error = unsafe { GetLastError() };
                unsafe { drop(Box::from_raw(runtime)) };
                return Err(FspError::WIN32(error));
            }
        }
        unsafe { &*runtime }
            .block_on(async {
                // 교시: "wasm-direct-core task spawn + pipe2"
                let reply = builtins::pipe::pipe2(REPLY_DEPTH).await?;
                let work: Action = Box::new(move |owner| {
                    Box::pin(async move {
                        let path = match subject {
                            Subject::Path(path) => path,
                            Subject::File(id) => owner
                                .entry(id)
                                .map(|entry| entry.path.clone())
                                .unwrap_or_default(),
                            Subject::Volume => String::new(),
                        };
                        let result = action(owner).await;
                        // 교시: "직접 화면과 로그를 보면서 제어하는 방식만
                        // 허용한다."
                        if let Err(error) = &result
                            && !matches!(
                                error.kind(),
                                ErrorKind::NotFound | ErrorKind::AlreadyExists
                            )
                        {
                            let message = alloc::format!(
                                "filesystem {operation} {path:?}: {error:?}\n"
                            );
                            let _ = builtins::pipe::write(
                                message.as_bytes(),
                                ERROR_OUTPUT,
                                message.len() as u64,
                                false,
                            )
                            .await;
                        }
                        let _ = reply.tx.send(result).await;
                        let _ = reply.tx.close().await;
                    })
                });
                let submitted = self.requests.send(Some(work)).await;
                let result = match submitted {
                    Ok(()) => reply.rx.next().await?,
                    Err(error) => Err(error),
                };
                reply.rx.close().await?;
                result
            })
            .map_err(fault)
    }

    fn info(&self, name: &str) -> winfsp::Result<FileInfo> {
        let path = name.to_string();
        self.command("metadata", Subject::Path(path.clone()), move |owner| {
            Box::pin(async move { owner.filesystem.metadata(&path).await })
        })
        .map(file_info)
    }

    // 교시: "파일시스템과 파일 목록의 접근 실패를 해결하라."
    // Retain junction metadata so directory deletion removes the link entry.
    fn reparse(&self, path: String, buffer: &mut [u8]) -> winfsp::Result<u64> {
        let bytes = self
            .command("reparse", Subject::Path(path.clone()), move |owner| {
                Box::pin(async move {
                    if owner
                        .filesystem
                        .metadata(&path)
                        .await?
                        .reparse_tag
                        .is_none()
                    {
                        return Ok(None);
                    }
                    owner.filesystem.reparse(&path).await.map(Some)
                })
            })?
            .ok_or(FspError::WIN32(ERROR_NOT_A_REPARSE_POINT))?;
        if bytes.len() > buffer.len() {
            return Err(FspError::WIN32(ERROR_INSUFFICIENT_BUFFER));
        }
        buffer[..bytes.len()].copy_from_slice(&bytes);
        Ok(bytes.len() as u64)
    }
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이
// 해당 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는
// 식으로 작업 큐를 구성해 처리해야 한다."
impl FileSystemContext for Host {
    type FileContext = Context;

    // 교시: "모든 wasm-direct-fs 는 콘솔에서든 탐색기에서든 명령어로든
    // 언마운트가능한 상태로 하라. 즉, 이동식 장치와 같은 상태여야 한다."
    fn control(
        &self,
        _context: &Context,
        code: u32,
        _input: &[u8],
        _output: &mut [u8],
    ) -> winfsp::Result<u32> {
        if code != EJECT_CONTROL {
            return Err(FspError::WIN32(ERROR_INVALID_PARAMETER));
        }
        self.command("eject", Subject::Volume, |owner| {
            Box::pin(async move {
                owner.filesystem.flush().await?;
                owner.shutdown.send(true).await?;
                Ok(0)
            })
        })
    }

    fn get_security_by_name(
        &self,
        name: &U16CStr,
        _security: Option<&mut [c_void]>,
        resolve: impl FnOnce(&U16CStr) -> Option<FileSecurity>,
    ) -> winfsp::Result<FileSecurity> {
        if let Some(info) = resolve(name) {
            return Ok(info);
        }
        let info = self.info(&path(name)?)?;
        Ok(FileSecurity {
            reparse: false,
            sz_security_descriptor: 0,
            attributes: info.file_attributes,
        })
    }

    fn open(
        &self,
        name: &U16CStr,
        _options: u32,
        _access: u32,
        info: &mut OpenFileInfo,
    ) -> winfsp::Result<Context> {
        let path = path(name)?;
        let (id, metadata) =
            self.command("open", Subject::Path(path.clone()), move |owner| {
                Box::pin(async move { owner.open(path).await })
            })?;
        *info.as_mut() = file_info(metadata);
        Ok(Context { id })
    }

    fn close(&self, context: Context) {
        let id = context.id;
        let _ = self.command("close", Subject::File(id), move |owner| {
            Box::pin(async move {
                let entry =
                    owner.entries.remove(&id).ok_or(ErrorKind::NotFound)?;
                if entry.written {
                    owner.filesystem.flush().await?;
                }
                Ok(())
            })
        });
    }

    fn create(
        &self,
        name: &U16CStr,
        options: u32,
        _access: u32,
        _attributes: u32,
        _security: Option<&[c_void]>,
        _size: u64,
        _extra: Option<&[u8]>,
        _reparse: bool,
        info: &mut OpenFileInfo,
    ) -> winfsp::Result<Context> {
        let path = path(name)?;
        let (id, metadata) = self.command(
            "create",
            Subject::Path(path.clone()),
            move |owner| {
                Box::pin(async move {
                    if options & FILE_DIRECTORY != 0 {
                        owner.filesystem.mkdir(&path).await?;
                    } else {
                        owner.filesystem.create(&path, CREATE_MODE).await?;
                    }
                    owner.open(path).await
                })
            },
        )?;
        *info.as_mut() = file_info(metadata);
        Ok(Context { id })
    }

    fn cleanup(&self, context: &Context, _name: Option<&U16CStr>, flags: u32) {
        if flags & CLEANUP_DELETE != 0 {
            let id = context.id;
            let _ = self.command("remove", Subject::File(id), move |owner| {
                Box::pin(async move {
                    let entry = owner.entry(id)?;
                    owner.filesystem.remove(&entry.path, entry.directory).await
                })
            });
        }
    }

    fn flush(
        &self,
        context: Option<&Context>,
        info: &mut FileInfo,
    ) -> winfsp::Result<()> {
        let id = context.map(|context| context.id);
        let result = self.command("flush", Subject::Volume, move |owner| {
            Box::pin(async move {
                owner.filesystem.flush().await?;
                match id {
                    Some(id) => {
                        let path = &owner.entry(id)?.path;
                        owner.filesystem.metadata(path).await.map(Some)
                    }
                    None => Ok(None),
                }
            })
        })?;
        if let Some(metadata) = result {
            *info = file_info(metadata);
        }
        Ok(())
    }

    fn get_file_info(
        &self,
        context: &Context,
        info: &mut FileInfo,
    ) -> winfsp::Result<()> {
        let id = context.id;
        *info = file_info(self.command(
            "metadata",
            Subject::File(id),
            move |owner| {
                Box::pin(async move {
                    owner.filesystem.metadata(&owner.entry(id)?.path).await
                })
            },
        )?);
        Ok(())
    }

    fn read(
        &self,
        context: &Context,
        buffer: &mut [u8],
        offset: u64,
    ) -> winfsp::Result<u32> {
        let id = context.id;
        let length = buffer.len() as u64;
        let bytes = self.command("read", Subject::File(id), move |owner| {
            Box::pin(async move {
                owner
                    .filesystem
                    .read(&owner.entry(id)?.path, offset, length)
                    .await
            })
        })?;
        buffer[..bytes.len()].copy_from_slice(&bytes);
        u32::try_from(bytes.len())
            .map_err(|_| FspError::WIN32(ERROR_INVALID_PARAMETER))
    }

    fn write(
        &self,
        context: &Context,
        buffer: &[u8],
        offset: u64,
        eof: bool,
        constrained: bool,
        info: &mut FileInfo,
    ) -> winfsp::Result<u32> {
        let id = context.id;
        let bytes = buffer.to_vec();
        let options = WriteOptions {
            offset,
            append: eof,
            constrained,
        };
        let result =
            self.command("write", Subject::File(id), move |owner| {
                Box::pin(async move {
                    owner.entry_mut(id)?.written = true;
                    owner
                        .filesystem
                        .write_at(&owner.entry(id)?.path, &bytes, options)
                        .await
                })
            })?;
        *info = file_info(result.metadata);
        u32::try_from(result.written)
            .map_err(|_| FspError::WIN32(ERROR_INVALID_PARAMETER))
    }

    fn overwrite(
        &self,
        context: &Context,
        _attr: u32,
        _replace: bool,
        _size: u64,
        _extra: Option<&[u8]>,
        info: &mut FileInfo,
    ) -> winfsp::Result<()> {
        self.set_file_size(context, 0, false, info)
    }

    fn set_file_size(
        &self,
        context: &Context,
        size: u64,
        allocation: bool,
        info: &mut FileInfo,
    ) -> winfsp::Result<()> {
        let id = context.id;
        let metadata =
            self.command("truncate", Subject::File(id), move |owner| {
                Box::pin(async move {
                    if !allocation {
                        owner.entry_mut(id)?.written = true;
                        owner
                            .filesystem
                            .truncate(&owner.entry(id)?.path, size)
                            .await?;
                    }
                    owner.filesystem.metadata(&owner.entry(id)?.path).await
                })
            })?;
        *info = file_info(metadata);
        Ok(())
    }

    fn rename(
        &self,
        context: &Context,
        _old: &U16CStr,
        new: &U16CStr,
        replace: bool,
    ) -> winfsp::Result<()> {
        let id = context.id;
        let new = path(new)?;
        self.command("rename", Subject::File(id), move |owner| {
            Box::pin(async move { owner.rename(id, new, replace).await })
        })
    }

    fn set_delete(
        &self,
        context: &Context,
        _name: &U16CStr,
        delete: bool,
    ) -> winfsp::Result<()> {
        let id = context.id;
        self.command("set-delete", Subject::File(id), move |owner| {
            Box::pin(async move {
                owner.filesystem.writable()?;
                let entry = owner.entry(id)?;
                if delete
                    && entry.directory
                    && !entry.reparse
                    && !owner.filesystem.list(&entry.path).await?.is_empty()
                {
                    return Err(ErrorKind::DirectoryNotEmpty.into());
                }
                // The native Cleanup request carries the final delete flag.
                Ok(())
            })
        })
    }

    fn get_reparse_point_by_name(
        &self,
        name: &U16CStr,
        _directory: bool,
        buffer: &mut [u8],
    ) -> winfsp::Result<u64> {
        self.reparse(path(name)?, buffer)
    }

    fn get_reparse_point(
        &self,
        _context: &Context,
        name: &U16CStr,
        buffer: &mut [u8],
    ) -> winfsp::Result<u64> {
        self.reparse(path(name)?, buffer)
    }

    fn read_directory(
        &self,
        context: &Context,
        _pattern: Option<&U16CStr>,
        marker: DirMarker,
        buffer: &mut [u8],
    ) -> winfsp::Result<u32> {
        let id = context.id;
        let reset = marker.is_none();
        let marker = marker.inner().map(<[u16]>::to_vec);
        let entries =
            self.command("read-directory", Subject::File(id), move |owner| {
                Box::pin(async move { owner.list(id, reset, marker).await })
            })?;
        let mut cursor = 0;
        for (name, metadata) in entries {
            let mut entry: DirInfo = DirInfo::new();
            *entry.file_info_mut() = file_info(metadata);
            let name = name.encode_utf16().collect::<Vec<_>>();
            entry.set_name_raw(name.as_slice())?;
            if !entry.append_to_buffer(buffer, &mut cursor) {
                return Ok(cursor);
            }
        }
        DirInfo::<DIRECTORY_NAME>::finalize_buffer(buffer, &mut cursor);
        Ok(cursor)
    }

    fn get_volume_info(&self, info: &mut VolumeInfo) -> winfsp::Result<()> {
        let (total, available) =
            self.command("capacity", Subject::Volume, |owner| {
                Box::pin(async move { owner.filesystem.capacity().await })
            })?;
        info.total_size = total;
        info.free_size = available;
        info.set_volume_label(FILESYSTEM_NAME);
        Ok(())
    }
}

pub async fn run(
    runtime: RuntimeBuilder,
    filesystem: Filesystem,
    mountpoint: &str,
    control: Option<&str>,
    owner: Option<u32>,
    lifetime: &TypedRx<Lifetime>,
) -> Result<()> {
    let owner = crate::lifetime::Owner::open(owner)?;
    // 교시: "wasm-direct-fs 마운트 시 OS 브라우저에서 표시할 때도
    // 이 로고를 사용한다"
    let icon_root = filesystem.store.root();
    // 교시: "std crate 는 그 어떤 경우에도 절대 사용할 수 없다."
    // Resolve the signed runtime from its native installation record. The
    // bundled build headers do not require the runtime installer to add an SDK.
    for key in RUNTIME_KEYS {
        let key: Vec<u16> = key.encode_utf16().chain(Some(0)).collect();
        let name: Vec<u16> =
            RUNTIME_DIRECTORY.encode_utf16().chain(Some(0)).collect();
        let mut path = alloc::vec![0u16; REGISTRY_PATH_UNITS];
        let mut length = (path.len() * size_of::<u16>()) as u32;
        // SAFETY: terminated key/name and writable byte-counted output.
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                name.as_ptr(),
                RRF_RT_REG_SZ,
                core::ptr::null_mut(),
                path.as_mut_ptr().cast(),
                &mut length,
            )
        };
        if status != 0 {
            continue;
        }
        path.truncate(length as usize / size_of::<u16>() - 1);
        path.extend(RUNTIME_LIBRARY.encode_utf16().chain(Some(0)));
        // SAFETY: this absolute UTF-16 path remains live through the call.
        if unsafe { LoadLibraryW(path.as_ptr()) }.is_null() {
            return Err(Error::last_os_error());
        }
        break;
    }
    let _initialization = winfsp::winfsp_init().map_err(driver_fault)?;
    let mut params = VolumeParams::new();
    params
        .filesystem_name(FILESYSTEM_NAME)
        .sector_size(SECTOR_SIZE)
        .sectors_per_allocation_unit(ALLOCATION_SECTORS)
        .max_component_length(MAX_COMPONENT)
        .case_sensitive_search(true)
        .case_preserved_names(true)
        .unicode_on_disk(true)
        .reparse_points(true)
        .read_only_volume(filesystem.read_only)
        .device_control(true)
        .persistent_acls(false);
    // 교시: "여기서 성능이란 대역폭과 지연시간을 의미한다."
    let slot = unsafe { FlsAlloc(Some(release_runtime)) };
    if slot == FLS_OUT_OF_INDEXES {
        return Err(ErrorKind::OutOfMemory.into());
    }
    // 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
    // 서브시스템이기도 하다."
    let requests = builtins::pipe::pipe2(REQUEST_DEPTH).await?;
    let shutdown = builtins::pipe::pipe2(REPLY_DEPTH).await?;
    let workers = PoolBuilder {
        cpu_affinity: false,
        max_local_threads: OWNER_THREADS,
        rt: runtime.clone(),
    }
    .build(owner::run)
    .await?;
    workers
        .send(Start {
            filesystem,
            requests: requests.rx,
            shutdown: shutdown.tx.detach(),
        })
        .await?;
    let context = Host {
        runtime: runtime.clone(),
        slot,
        requests: requests.tx.detach(),
    };
    let params = cfg_select! {
        feature = "operation-trace" => {
            winfsp::host::FileSystemParams::default_params_debug(
                params,
                winfsp::host::DebugMode::all(),
            )
        }
        _ => winfsp::host::FileSystemParams::default_params(params),
    };
    let result = async {
        let mut host =
            FileSystemHost::<Host>::new_with_options(params, context)
                .map_err(driver_fault)?;
        // 교시: "예를 들어, \"C:\" 를 \"D:\" 로 마운트한다면, \"D:\" 가
        // 편집기에서 보여야 하는 식이다."
        // Mount Manager publishes the drive in the global device namespace,
        // including the user's unelevated editor and desktop session.
        let device = format!(r"\\.\{mountpoint}");
        host.mount(device.as_str()).map_err(driver_fault)?;
        host.start().map_err(driver_fault)?;
        let _icon = icon::Registration::install(icon_root, mountpoint).await?;
        let _eject = eject::Registration::install(mountpoint)?;
        let control = async {
            let Some(control) = control else {
                return core::future::pending().await;
            };
            let path = wasm_direct_core::path::PathBuf::try_from(control)?;
            loop {
                builtins::time::sleep(CONTROL_INTERVAL).await?;
                match wasm_direct_core::fs::read(&path).await {
                    Ok(_) => return Ok(()),
                    Err(error) if *error.kind() == ErrorKind::NotFound => (),
                    Err(error) => return Err(error),
                }
            }
        };
        // 교시: "파일 마운트, VPN 등 일체는 컨트롤러 종료 시 자동으로
        // 제거되도록 하라."
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
        // 끊기지 않게 하는 것을 포함한다."
        // The volume ends within one owner interval of its controller's exit,
        // so no package process outlives the resident's stop. A queue handoff
        // pauses this watch until the successor serving that queue becomes
        // the owner.
        let parent = async {
            let mut owner = owner;
            let mut paused = false;
            let mut changed = core::pin::pin!(lifetime.next());
            loop {
                if !paused && owner.stopped() {
                    return Ok(());
                }
                let tick = core::pin::pin!(builtins::time::sleep(
                    crate::consts::OWNER_INTERVAL
                ));
                match select(changed.as_mut(), tick).await {
                    Either::Left((event, _)) => {
                        match event? {
                            Lifetime::Paused => paused = true,
                            Lifetime::Resumed(id) => {
                                if id.is_some() {
                                    owner = crate::lifetime::Owner::open(id)?;
                                }
                                paused = false;
                            }
                        }
                        changed.set(lifetime.next());
                    }
                    Either::Right((slept, _)) => slept?,
                }
            }
        };
        // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
        // A nonempty message keeps the receive pending until ejection.
        let ejected = async { shutdown.rx.next().await.map(|_| ()) };
        let control = core::pin::pin!(control);
        let parent = core::pin::pin!(parent);
        match select(core::pin::pin!(ejected), select(control, parent)).await {
            Either::Left((result, _))
            | Either::Right((Either::Left((result, _)), _))
            | Either::Right((Either::Right((result, _)), _)) => result,
        }
    }
    .await;
    // The dispatcher finishes its callbacks before the owner receives its
    // terminal command. Every reply has a single submitting recipient.
    let stopped = requests.tx.send(None).await;
    drop(workers);
    let closed = requests.tx.close().await;
    shutdown.rx.close().await?;
    shutdown.tx.close().await?;
    result?;
    stopped?;
    closed
}
