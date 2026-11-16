//! Driver requests are translated into wasm-direct-fs commands on the core
//! runtime.
use crate::consts::{INLINE_BYTES, WRITE_PART};
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec::Vec,
};
use serde::{Deserialize, Serialize};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    path::PathBuf,
    result::Result,
};
use wasm_direct_fs::Filesystem as Store;

#[derive(Clone)]
pub struct Filesystem {
    pub store: Store,
    pub read_only: bool,
    remote: Option<crate::remote::Filesystem>,
}

#[derive(Copy, Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct WriteOptions {
    pub offset: u64,
    pub append: bool,
    pub constrained: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Metadata {
    pub directory: bool,
    pub size: u64,
    pub created_ms: i64,
    pub modified_ms: i64,
    // 교시: "파일시스템과 파일 목록의 접근 실패를 해결하라."
    // 교시: "모든 타입과 아키텍처의 운영체계가 모두 하나의 계정에 연결되어
    // 네트워크, 가상사설망, 파일시스템, 원격데스크톱 등이 동작해야 한다."
    // Every OS reads the one wire form of a Windows export entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reparse_tag: Option<u32>,
}

// 교시: "여기서 성능이란 대역폭과 지연시간을 의미한다."
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WriteResult {
    pub written: usize,
    pub metadata: Metadata,
}

impl Filesystem {
    pub fn new(root: &str, read_only: bool) -> Result<Self> {
        // 교시: "std crate 는 그 어떤 경우에도 절대 사용할 수 없다."
        let absolute = cfg_select! {
            unix => root.starts_with('/'),
            windows => {
                root.starts_with("\\\\")
                    || root.starts_with("//")
                    || matches!(
                        root.as_bytes(),
                        [drive, b':', b'/' | b'\\', ..]
                            if drive.is_ascii_alphabetic()
                    )
            }
        };
        if !absolute {
            bail!(InvalidInput, "filesystem root requires an absolute path");
        }
        let root = Box::leak(root.to_string().into_boxed_str());
        let store = Store::new(root);
        Ok(Self::from_store(store, read_only))
    }

    pub const fn from_store(store: Store, read_only: bool) -> Self {
        Self {
            store,
            read_only,
            remote: None,
        }
    }

    pub fn with_remote(mut self, remote: crate::remote::Remote) -> Self {
        self.remote = Some(crate::remote::Filesystem::new(remote));
        self
    }

    pub async fn capacity(&self) -> Result<(u64, u64)> {
        if let Some(remote) = &self.remote {
            return remote.capacity().await;
        }
        cfg_select! {
            unix => {
                use wasm_direct_core::primitive::U64Primitive;

                let root = alloc::ffi::CString::new(self.store.root())?;
                let mut stat = core::mem::MaybeUninit::<libc::statvfs>::uninit();
                // SAFETY: root is terminated and the kernel initializes the stat.
                if unsafe { libc::statvfs(root.as_ptr(), stat.as_mut_ptr()) } != 0 {
                    return Err(wasm_direct_core::error::Error::last_os_error());
                }
                let stat = unsafe { stat.assume_init() };
                Ok((
                    stat.f_blocks
                        .to_u64()
                        .saturating_mul(stat.f_frsize.to_u64()),
                    stat.f_bavail
                        .to_u64()
                        .saturating_mul(stat.f_frsize.to_u64()),
                ))
            }
            windows => {
                let path: Vec<u16> =
                    self.store.root().encode_utf16().chain(Some(0)).collect();
                let (mut available, mut total, mut free) = (0, 0, 0);
                // SAFETY: owned UTF-16 input and writable integer outputs.
                if unsafe {
                    windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
                        path.as_ptr(),
                        &mut available,
                        &mut total,
                        &mut free,
                    )
                } == 0
                {
                    return Err(wasm_direct_core::error::Error::last_os_error());
                }
                Ok((total, available))
            }
        }
    }

    pub fn name(path: &str) -> Result<&str> {
        let name = path.trim_start_matches('/');
        if name.contains('\0')
            || name.contains('\\')
            || name.contains(':')
            || name.split('/').any(|part| part == ".." || part == ".")
        {
            bail!(PermissionDenied, "filesystem path escapes its root");
        }
        Ok(name)
    }

    pub fn writable(&self) -> Result<()> {
        if self.read_only {
            return Err(ErrorKind::ReadOnlyFilesystem.into());
        }
        Ok(())
    }

    pub async fn metadata(&self, name: &str) -> Result<Metadata> {
        let name = Self::name(name)?;
        if let Some(remote) = &self.remote {
            return remote.metadata(name).await;
        }
        if name.is_empty() {
            return Ok(Metadata {
                directory: true,
                size: 0,
                created_ms: 0,
                modified_ms: 0,
                reparse_tag: None,
            });
        }
        match self.store.stat(name).await {
            Ok(stat) => Ok(Metadata {
                directory: false,
                size: stat.size,
                created_ms: stat.created,
                modified_ms: stat.modified,
                reparse_tag: None,
            }),
            Err(error) if *error.kind() == ErrorKind::NotFound => {
                self.store.list(name).await?;
                Ok(Metadata {
                    directory: true,
                    size: 0,
                    created_ms: 0,
                    modified_ms: 0,
                    reparse_tag: None,
                })
            }
            Err(error) => Err(error),
        }
    }

    pub async fn list(&self, name: &str) -> Result<Vec<(String, bool)>> {
        Ok(self
            .read_directory(name)
            .await?
            .into_iter()
            .map(|(name, metadata)| (name, metadata.directory))
            .collect())
    }

    // 교시: "파일시스템이든 파일 목록이든 뭐든 로드 분명 즉각 하라고 했을텐데?"
    // Carry directory metadata in the same queue completion as its names.
    pub async fn read_directory(
        &self,
        name: &str,
    ) -> Result<Vec<(String, Metadata)>> {
        let name = Self::name(name)?;
        if let Some(remote) = &self.remote {
            return remote.read_directory(name).await;
        }
        let mut entries = Vec::new();
        for entry in self.store.list(name).await? {
            let child = entry["name"]
                .as_str()
                .and_then(|value| value.rsplit('/').next())
                .ok_or(ErrorKind::InvalidData)?;
            let directory = entry["directory"].as_bool().unwrap_or(false);
            let metadata = if directory {
                Metadata {
                    directory,
                    size: 0,
                    created_ms: 0,
                    modified_ms: 0,
                    reparse_tag: None,
                }
            } else {
                self.metadata(&format!("{name}/{child}")).await?
            };
            entries.push((child.into(), metadata));
        }
        Ok(entries)
    }

    pub async fn read(
        &self,
        name: &str,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>> {
        if let Some(remote) = &self.remote {
            return remote.read(Self::name(name)?, offset, length).await;
        }
        self.store
            .read_range(Self::name(name)?, offset, length)
            .await
    }

    // 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만
    // 허용하고, 예외는 없다."
    #[cfg(windows)]
    pub async fn reparse(&self, name: &str) -> Result<Vec<u8>> {
        let name = Self::name(name)?;
        if let Some(remote) = &self.remote {
            return remote.reparse(name).await;
        }
        Err(wasm_direct_core::error::Error::from_raw_os_error(
            windows_sys::Win32::Foundation::ERROR_NOT_A_REPARSE_POINT as i32,
        ))
    }

    pub async fn create(&self, name: &str, mode: u32) -> Result<()> {
        self.writable()?;
        let name = Self::name(name)?;
        if let Some(remote) = &self.remote {
            return remote.create(name, mode).await;
        }
        match self.store.write_if(name, &[], None).await {
            Ok(_) => Ok(()),
            Err(error)
                if *error.kind() == ErrorKind::ResourceBusy
                    && self.store.stat(name).await.is_ok() =>
            {
                Err(ErrorKind::AlreadyExists.into())
            }
            Err(error) => Err(error),
        }
    }

    pub async fn write(
        &self,
        name: &str,
        offset: u64,
        bytes: &[u8],
        truncate: bool,
    ) -> Result<usize> {
        let end = offset
            .checked_add(
                u64::try_from(bytes.len())
                    .map_err(|_| ErrorKind::InvalidInput)?,
            )
            .ok_or(ErrorKind::InvalidInput)?;
        let options = WriteOptions {
            offset,
            ..WriteOptions::default()
        };
        Ok(self
            .replace(name, options, bytes, truncate.then_some(end))
            .await?
            .written)
    }

    pub async fn write_at(
        &self,
        name: &str,
        bytes: &[u8],
        options: WriteOptions,
    ) -> Result<WriteResult> {
        self.replace(name, options, bytes, None).await
    }

    pub async fn truncate(&self, name: &str, length: u64) -> Result<()> {
        self.replace(name, WriteOptions::default(), &[], Some(length))
            .await?;
        Ok(())
    }

    pub(crate) async fn replace(
        &self,
        name: &str,
        options: WriteOptions,
        bytes: &[u8],
        length: Option<u64>,
    ) -> Result<WriteResult> {
        self.writable()?;
        let name = Self::name(name)?;
        if let Some(remote) = &self.remote {
            return remote.replace(name, options, bytes, length).await;
        }
        // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
        // wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이
        // 해당 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는
        // 식으로 작업 큐를 구성해 처리해야 한다."
        // The caller's filesystem task owns the complete mutation.
        let written = self.replace_once(name, options, bytes, length).await?;
        let metadata = self.metadata(name).await?;
        Ok(WriteResult { written, metadata })
    }

    async fn replace_once(
        &self,
        name: &str,
        options: WriteOptions,
        bytes: &[u8],
        length: Option<u64>,
    ) -> Result<usize> {
        let stat = self.store.stat(name).await?;
        let mut contents = Vec::new();
        let (key, mapping) = if stat.size <= INLINE_BYTES as u64 {
            // A row can carry these bytes itself. Reading it through the
            // filesystem keeps the snapshot's key and bytes together and
            // avoids publishing and mapping an extra copy for a small write.
            let mut changed = false;
            let mut visit = |part: &[u8]| {
                if part.len() > INLINE_BYTES - contents.len() {
                    changed = true;
                    return Err(ErrorKind::WouldBlock.into());
                }
                contents.extend_from_slice(part);
                Ok(())
            };
            let key = match self.store.read_parts(name, &mut visit).await {
                Ok(key) => key,
                Err(_) if changed => return Err(ErrorKind::InvalidData.into()),
                Err(error) => return Err(error),
            };
            (key, None)
        } else {
            let (stat, path) = self.store.materialize(name).await?;
            if stat.size <= INLINE_BYTES as u64 {
                return Err(ErrorKind::InvalidData.into());
            }
            let length = usize::try_from(stat.size)
                .map_err(|_| ErrorKind::OutOfMemory)?;
            let mapping = mapping::Mapping::open(&path, length).await?;
            (stat.object, Some(mapping))
        };
        let previous = mapping
            .as_ref()
            .map_or(contents.as_slice(), |mapping| mapping.bytes());
        let old_length = previous.len();
        let start = if options.append {
            old_length
        } else {
            usize::try_from(options.offset)
                .map_err(|_| ErrorKind::InvalidInput)?
        };
        let bytes = if options.constrained {
            &bytes[..old_length.saturating_sub(start).min(bytes.len())]
        } else {
            bytes
        };
        if bytes.is_empty() && length.is_none() {
            return Ok(0);
        }
        let end = start
            .checked_add(bytes.len())
            .ok_or(ErrorKind::InvalidInput)?;
        let total = match length {
            Some(length) => {
                usize::try_from(length).map_err(|_| ErrorKind::OutOfMemory)?
            }
            None => old_length.max(end),
        };
        let mut cursor = 0usize;
        let mut fill = |part: &mut Vec<u8>| {
            let count = (total - cursor).min(WRITE_PART);
            part.resize(count, 0);
            let old_end = (cursor + count).min(previous.len());
            if cursor < old_end {
                part[..old_end - cursor]
                    .copy_from_slice(&previous[cursor..old_end]);
            }
            let write_start = cursor.max(start);
            let write_end = (cursor + count).min(end);
            if write_start < write_end {
                part[write_start - cursor..write_end - cursor].copy_from_slice(
                    &bytes[write_start - start..write_end - start],
                );
            }
            cursor += count;
            cursor == total
        };
        self.store
            .write_parts_if(name, Some(&key), &mut fill)
            .await?;
        Ok(bytes.len())
    }

    pub async fn mkdir(&self, name: &str) -> Result<()> {
        self.writable()?;
        if let Some(remote) = &self.remote {
            return remote.mkdir(Self::name(name)?).await;
        }
        let path = self.store.table_path(Self::name(name)?);
        builtins::fs::mkdir(&PathBuf::try_from(path)?, 0o700, true).await
    }

    pub async fn remove(&self, name: &str, directory: bool) -> Result<()> {
        self.writable()?;
        let name = Self::name(name)?;
        if name.is_empty() {
            return Err(ErrorKind::PermissionDenied.into());
        }
        if let Some(remote) = &self.remote {
            return remote.remove(name, directory).await;
        }
        if directory && !self.list(name).await?.is_empty() {
            return Err(ErrorKind::DirectoryNotEmpty.into());
        }
        self.store.delete(name).await
    }

    pub async fn rename(&self, old: &str, new: &str) -> Result<()> {
        self.writable()?;
        if let Some(remote) = &self.remote {
            return remote.rename(Self::name(old)?, Self::name(new)?).await;
        }
        self.store.rename(Self::name(old)?, Self::name(new)?).await
    }

    pub async fn flush(&self) -> Result<()> {
        if let Some(remote) = &self.remote {
            return remote.flush().await;
        }
        self.store.flush().await
    }
}

mod mapping {
    use wasm_direct_core::result::Result;

    cfg_select! {
        unix => {
            pub struct Mapping {
                region: wasm_direct_core::mmap::Mmap,
                _file: wasm_direct_core::fs::File,
                length: usize,
            }

            impl Mapping {
                pub async fn open(path: &str, length: usize) -> Result<Self> {
                    use wasm_direct_core::{
                        fd::AsRawFd,
                        fs::{File, FileOptions},
                        mmap::Mmap,
                        path::PathBuf,
                    };
                    let file = File::open(
                        &PathBuf::try_from(path)?,
                        FileOptions::default().read_only(),
                    )
                    .await?;
                    let region = Mmap::open(PathBuf::try_from(path)?)
                        .fd(file.as_raw_fd())
                        .capacity(length)
                        .read_only()
                        .shared()
                        .exact_capacity()
                        .build()?;
                    Ok(Self {
                        region,
                        _file: file,
                        length,
                    })
                }

                pub fn bytes(&self) -> &[u8] {
                    use wasm_direct_core::buf::Buf;
                    // SAFETY: the immutable object was materialized before mapping. Its
                    // published size bounds the initialized bytes and the mapping stays
                    // live.
                    unsafe {
                        core::slice::from_raw_parts(
                            self.region.as_ptr().cast::<u8>(),
                            self.length,
                        )
                    }
                }
            }
        }
        windows => {
            use wasm_direct_core::error::Error;

            pub struct Mapping {
                view: windows_sys::Win32::System::Memory::MEMORY_MAPPED_VIEW_ADDRESS,
                mapping: windows_sys::Win32::Foundation::HANDLE,
                _file: wasm_direct_core::fs::File,
                length: usize,
            }

            impl Mapping {
                pub async fn open(path: &str, length: usize) -> Result<Self> {
                    use wasm_direct_core::{
                        fd::AsRawFd,
                        fs::{File, FileOptions},
                        path::PathBuf,
                    };
                    use windows_sys::Win32::{
                        Foundation::CloseHandle,
                        System::Memory::{
                            CreateFileMappingW, FILE_MAP_READ, MapViewOfFile,
                            PAGE_READONLY,
                        },
                    };
                    // 교시: "비동기 엔진, 문법 체계, 정렬 체계, 코딩 체계는
                    // wasm-direct-core 의 eDMA 체계를 따르라."
                    let file = File::open(
                        &PathBuf::try_from(path)?,
                        FileOptions::default().read_only(),
                    )
                    .await?;
                    // Core's Windows descriptor stores the native handle address.
                    let handle = core::ptr::without_provenance_mut(
                        file.as_raw_fd().cast_unsigned() as usize,
                    );
                    // SAFETY: the handle and read-only mapping are retained by this
                    // object. Zero maximum size maps the immutable published file
                    // whole.
                    unsafe {
                        let mapping = CreateFileMappingW(
                            handle,
                            core::ptr::null(),
                            PAGE_READONLY,
                            0,
                            0,
                            core::ptr::null(),
                        );
                        if mapping.is_null() {
                            return Err(Error::last_os_error());
                        }
                        let view = MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, length);
                        if view.Value.is_null() {
                            let error = Error::last_os_error();
                            CloseHandle(mapping);
                            return Err(error);
                        }
                        Ok(Self {
                            view,
                            mapping,
                            _file: file,
                            length,
                        })
                    }
                }

                pub fn bytes(&self) -> &[u8] {
                    // SAFETY: the mapped file and view are owned for this entire
                    // borrow.
                    unsafe {
                        core::slice::from_raw_parts(
                            self.view.Value.cast::<u8>(),
                            self.length,
                        )
                    }
                }
            }

            impl Drop for Mapping {
                fn drop(&mut self) {
                    // SAFETY: each view and mapping handle came from this object alone.
                    unsafe {
                        windows_sys::Win32::System::Memory::UnmapViewOfFile(self.view);
                        windows_sys::Win32::Foundation::CloseHandle(self.mapping);
                    }
                }
            }
        }
    }
}
