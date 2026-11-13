//! Host directory metadata carried by core's owned work stream.

use alloc::{string::String, vec::Vec};
use core::{
    future::Future,
    mem,
    pin::Pin,
    task::{Context, Poll},
};
use wasm_direct_core::{
    builtins,
    edma::{
        result::IntoReturn,
        stream::{StreamReturn, WorkStream},
    },
    error::{Error, ErrorKind},
    futures::TryStreamExt,
    path::Path,
    result::Result,
    runtime::{WorkHandle, WorkId, spawn_local_work},
};
use wasm_direct_fs_driver::filesystem::Metadata;
use windows_sys::Win32::{
    Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_FILES, ERROR_SHARING_VIOLATION,
        FILETIME, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
    },
    Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FIND_FIRST_EX_LARGE_FETCH, FindClose, FindExInfoBasic,
        FindExSearchNameMatch, FindFirstFileExW, FindNextFileW,
        GetFileAttributesExW, GetFileAttributesW, GetFileExInfoStandard,
        INVALID_FILE_ATTRIBUTES, WIN32_FILE_ATTRIBUTE_DATA, WIN32_FIND_DATAW,
    },
};

use super::{
    consts::{DIRECTORY_PATTERN, FILETIME_EPOCH, FILETIME_MILLISECOND},
    listing::Entry,
};

// 교시: "파일시스템과 파일 목록의 접근 실패를 해결하라."
// Remove the native link entry; directory junctions retain their target
// and its contents, including when the target no longer exists.
pub(super) async fn remove_link(path: &Path) -> Result<bool> {
    let name = path.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
    let attributes = unsafe { GetFileAttributesW(name.as_ptr()) };
    if attributes == INVALID_FILE_ATTRIBUTES {
        return Err(last_error());
    }
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        return Ok(false);
    }
    if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        builtins::fs::rmdir(path).await?;
    } else {
        builtins::fs::unlink(path).await?;
    }
    Ok(true)
}

pub(super) async fn list(path: &Path) -> Result<Vec<Entry>> {
    Ok(entries(path)
        .await?
        .into_iter()
        .map(|(name, metadata)| Entry {
            name,
            directory: metadata.directory,
            size: Some(metadata.size),
            modified: Some(metadata.modified_ms),
        })
        .collect())
}

fn milliseconds(time: FILETIME) -> i64 {
    let ticks = (u64::from(time.dwHighDateTime) << u32::BITS)
        | u64::from(time.dwLowDateTime);
    (ticks / FILETIME_MILLISECOND)
        .checked_sub(FILETIME_EPOCH)
        .and_then(|time| i64::try_from(time).ok())
        .unwrap_or_default()
}

// 교시: "파일시스템과 파일 목록의 접근 실패를 해결하라."
// Metadata describes the entry, while normal data opens follow its link.
pub(super) async fn metadata(path: &Path) -> Result<Metadata> {
    let name = path.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
    let mut data = mem::MaybeUninit::<WIN32_FILE_ATTRIBUTE_DATA>::uninit();
    if unsafe {
        GetFileAttributesExW(
            name.as_ptr(),
            GetFileExInfoStandard,
            data.as_mut_ptr().cast(),
        )
    } == 0
    {
        // 교시: "인지가능한 모든 리소스를 등록해야 하므로"
        // In-use system files such as pagefile.sys deny their attribute
        // query, and their directory entry carries the same metadata.
        if unsafe { GetLastError() } == ERROR_SHARING_VIOLATION {
            return found(&name);
        }
        return Err(last_error());
    }
    let data = unsafe { data.assume_init() };
    let reparse_tag =
        if data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            let bytes = crate::platform::path::reparse(path).await?;
            let tag = bytes
                .get(..size_of::<u32>())
                .ok_or(ErrorKind::InvalidData)?;
            Some(u32::from_le_bytes(tag.try_into().unwrap()))
        } else {
            None
        };
    Ok(Metadata {
        directory: data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0,
        size: (u64::from(data.nFileSizeHigh) << u32::BITS)
            | u64::from(data.nFileSizeLow),
        created_ms: milliseconds(data.ftCreationTime),
        modified_ms: milliseconds(data.ftLastWriteTime),
        reparse_tag,
    })
}

pub(super) async fn entries(path: &Path) -> Result<Vec<(String, Metadata)>> {
    let mut entries = Vec::new();
    let Some(mut listing) = listdir(path)? else {
        return Ok(entries);
    };
    while let Some(entry) = listing.try_next().await? {
        // 교시: "인지가능한 모든 리소스를 등록해야 하므로"
        // Native junctions and symbolic links remain visible in their
        // directory.
        let length = entry
            .cFileName
            .iter()
            .position(|&unit| unit == 0)
            .ok_or(ErrorKind::InvalidData)?;
        let name = String::from_utf16(&entry.cFileName[..length])
            .map_err(|_| ErrorKind::InvalidData)?;
        if matches!(name.as_str(), "." | "..") {
            continue;
        }
        entries.push((name, described(&entry)));
    }
    Ok(entries)
}

fn described(entry: &WIN32_FIND_DATAW) -> Metadata {
    let directory = entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
    let size = (u64::from(entry.nFileSizeHigh) << u32::BITS)
        | u64::from(entry.nFileSizeLow);
    let reparse_tag = (entry.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT
        != 0)
        .then_some(entry.dwReserved0);
    Metadata {
        directory,
        size,
        created_ms: milliseconds(entry.ftCreationTime),
        modified_ms: milliseconds(entry.ftLastWriteTime),
        reparse_tag,
    }
}

// The directory entry of one name, the metadata source of a file whose
// attribute query its owner denies.
fn found(name: &[u16]) -> Result<Metadata> {
    let mut data = mem::MaybeUninit::<WIN32_FIND_DATAW>::uninit();
    let dirp = unsafe {
        FindFirstFileExW(
            name.as_ptr(),
            FindExInfoBasic,
            data.as_mut_ptr().cast(),
            FindExSearchNameMatch,
            core::ptr::null(),
            0,
        )
    };
    if dirp == INVALID_HANDLE_VALUE {
        return Err(last_error());
    }
    // SAFETY: the search handle and its first entry belong to this call.
    unsafe { FindClose(dirp) };
    Ok(described(&unsafe { data.assume_init() }))
}

fn listdir(path: &Path) -> Result<Option<WorkStream<WIN32_FIND_DATAW>>> {
    let mut path = path.encode_utf16().collect::<Vec<_>>();
    path.extend_from_slice(&DIRECTORY_PATTERN);
    let mut data = mem::MaybeUninit::<WIN32_FIND_DATAW>::uninit();
    // The browser uses long names. Read their metadata in a larger native
    // query buffer without asking the volume for each short-name alias.
    let dirp = unsafe {
        FindFirstFileExW(
            path.as_ptr(),
            FindExInfoBasic,
            data.as_mut_ptr().cast(),
            FindExSearchNameMatch,
            core::ptr::null(),
            FIND_FIRST_EX_LARGE_FETCH,
        )
    };
    if dirp == INVALID_HANDLE_VALUE {
        // 교시: "파일시스템 탭의 루트 디렉토리 화면도 일반 디렉토리처럼
        // 구성해야 한다." A wildcard without a first entry is an empty
        // directory, including a mounted volume after its last file is removed.
        let error = unsafe { GetLastError() };
        return if error == ERROR_FILE_NOT_FOUND {
            Ok(None)
        } else {
            Err(Error::from_raw_os_error(error as i32))
        };
    }
    let data = unsafe { data.assume_init() };
    let mut ret = StreamReturn::uninit();
    let work_id = spawn_local_work(Listdir {
        dirp,
        first: Some(data),
        // SAFETY: WorkStream owns the slot and aborts this work before drop.
        ret: unsafe { &*ret.as_ptr() },
        work_id: WorkId::current(),
    });
    Ok(Some(WorkStream::new(work_id, ret)))
}

// The core Windows directory worker owns the enumeration and its return
// slot in this form. Retain its metadata for the Host file browser too;
// each entry then needs no second open and status request.
struct Listdir {
    dirp: HANDLE,
    first: Option<WIN32_FIND_DATAW>,
    ret: &'static IntoReturn<Result<WIN32_FIND_DATAW>>,
    work_id: WorkId,
}

impl Unpin for Listdir {}

impl Future for Listdir {
    type Output = ();

    fn poll(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Self::Output> {
        // Do nothing if the data is not taken yet.
        if self.ret.is_ready() {
            return Poll::Pending;
        }

        // Poll next
        let entry = match self.first.take() {
            Some(entry) => entry,
            None => {
                let mut data = mem::MaybeUninit::uninit();
                if unsafe { FindNextFileW(self.dirp, data.as_mut_ptr()) } == 0 {
                    if unsafe { GetLastError() } == ERROR_NO_MORE_FILES {
                        self.ret.close();
                    } else {
                        self.ret.write(Err(last_error()));
                    }
                    self.work_id.wake();
                    return Poll::Ready(());
                }
                unsafe { data.assume_init() }
            }
        };

        // Store
        self.ret.write(Ok(entry));
        self.work_id.wake();
        Poll::Pending
    }
}

impl WorkHandle for Listdir {}

impl Drop for Listdir {
    #[inline]
    fn drop(&mut self) {
        // SAFETY: This worker owns the enumeration handle until drop.
        unsafe { FindClose(self.dirp) };
    }
}

fn last_error() -> Error {
    Error::from_raw_os_error(unsafe { GetLastError() } as i32)
}
