//! Desktop/modec/src/files.rs::Archive, using the original memory-only API.
//! The existing process service owns this decoder; eDMA owns its input/output.

use alloc::{ffi::CString, format, string::ToString};
use core::{
    ffi::{CStr, c_char, c_int, c_void},
    marker::PhantomData,
    mem, ptr,
};

use wasm_direct_core::{builtins, error::ErrorKind};

use crate::commands::write;

use super::*;

type FileMode = cfg_select! {
    target_os = "linux" => u32,
    _ => u16,
};

struct Library(*mut c_void);

#[cfg(unix)]
unsafe extern "C" {
    fn dlopen(path: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, name: *const c_char) -> *mut c_void;
    fn dlclose(handle: *mut c_void) -> c_int;
    fn dlerror() -> *const c_char;
}

unsafe extern "C" {
    fn setlocale(category: c_int, locale: *const c_char) -> *mut c_char;
}

impl Library {
    fn open(path: &str) -> Result<Self> {
        cfg_select! {
            unix => {
                ensure!(
                    path.starts_with('/'),
                    "Absolute archive library path required"
                );
                let path = CString::new(path)?;
                // dylib/native.rs::new: hold the library for every loaded
                // symbol.
                let handle = unsafe { dlopen(path.as_ptr(), 2) };
                if handle.is_null() {
                    let error = unsafe { dlerror() };
                    anyhow::bail!(
                        "Archive library: {}",
                        if error.is_null() {
                            "load failed".into()
                        } else {
                            unsafe { CStr::from_ptr(error) }.to_string_lossy()
                        }
                    );
                }
                Ok(Self(handle))
            }
            windows => {
                use windows_sys::Win32::System::LibraryLoader::{
                    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
                    LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
                };
                ensure!(
                    crate::process::windows::absolute(path),
                    "Absolute archive library path required"
                );
                ensure!(
                    !path.contains('\0'),
                    "Archive library path contains a delimiter"
                );
                // LoadLibraryExW requires native separators, including when the
                // caller's absolute binding uses eDMA's forward-slash spelling.
                let path: Vec<u16> =
                    path.replace('/', "\\").encode_utf16().chain([0]).collect();
                // process/windows/sandbox.rs::spawn, with this explicit DLL's
                // dependencies.
                let handle = unsafe {
                    LoadLibraryExW(
                        path.as_ptr(),
                        ptr::null_mut(),
                        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR
                            | LOAD_LIBRARY_SEARCH_SYSTEM32,
                    )
                };
                ensure!(
                    !handle.is_null(),
                    "Archive library load failed: {}",
                    unsafe { windows_sys::Win32::Foundation::GetLastError() }
                );
                Ok(Self(handle.cast()))
            }
        }
    }

    unsafe fn function<T: Copy>(&self, name: &CStr) -> Result<T> {
        let symbol = cfg_select! {
            unix => unsafe { dlsym(self.0, name.as_ptr()) },
            windows => unsafe {
                windows_sys::Win32::System::LibraryLoader::GetProcAddress(
                    self.0.cast(),
                    name.as_ptr().cast(),
                )
            }
            .map(|value| value as *const () as *mut c_void)
            .unwrap_or(ptr::null_mut()),
        };
        ensure!(
            !symbol.is_null()
                && mem::size_of::<T>() == mem::size_of_val(&symbol),
            "Archive symbol absent: {}",
            name.to_string_lossy()
        );
        // The fields below spell the libarchive header's exact function types.
        Ok(unsafe { mem::transmute_copy(&symbol) })
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        cfg_select! {
            unix => unsafe {
                dlclose(self.0);
            },
            windows => unsafe {
                windows_sys::Win32::Foundation::FreeLibrary(self.0.cast());
            },
            _ => {}
        }
    }
}

pub(crate) struct Api {
    _library: Library,
    new: unsafe extern "C" fn() -> *mut c_void,
    filters: unsafe extern "C" fn(*mut c_void) -> c_int,
    formats: unsafe extern "C" fn(*mut c_void) -> c_int,
    raw: unsafe extern "C" fn(*mut c_void) -> c_int,
    open: unsafe extern "C" fn(*mut c_void, *const c_void, usize) -> c_int,
    next: unsafe extern "C" fn(*mut c_void, *mut *mut c_void) -> c_int,
    data: unsafe extern "C" fn(*mut c_void, *mut c_void, usize) -> isize,
    free: unsafe extern "C" fn(*mut c_void) -> c_int,
    error: unsafe extern "C" fn(*mut c_void) -> *const c_char,
    format: unsafe extern "C" fn(*mut c_void) -> c_int,
    filter: unsafe extern "C" fn(*mut c_void, c_int) -> c_int,
    utf8: unsafe extern "C" fn(*mut c_void) -> *const c_char,
    name: unsafe extern "C" fn(*mut c_void) -> *const c_char,
    mode: unsafe extern "C" fn(*mut c_void) -> FileMode,
}

impl Api {
    pub(crate) fn load(path: &str) -> Result<Self> {
        let library = Library::open(path)?;
        let (category, locale) = cfg_select! {
            windows => (2, c".UTF8"),
            target_os = "macos" => (2, c"en_US.UTF-8"),
            _ => (0, c"C.UTF-8"),
        };
        // Preserve the original UTF-8 filename conversion inside this owned
        // decoder process; the resident controller's locale is untouched.
        ensure!(
            !unsafe { setlocale(category, locale.as_ptr()) }.is_null(),
            "UTF-8 archive locale unavailable"
        );
        Ok(Self {
            new: unsafe { library.function(c"archive_read_new")? },
            filters: unsafe {
                library.function(c"archive_read_support_filter_all")?
            },
            formats: unsafe {
                library.function(c"archive_read_support_format_all")?
            },
            raw: unsafe {
                library.function(c"archive_read_support_format_raw")?
            },
            open: unsafe { library.function(c"archive_read_open_memory")? },
            next: unsafe { library.function(c"archive_read_next_header")? },
            data: unsafe { library.function(c"archive_read_data")? },
            free: unsafe { library.function(c"archive_read_free")? },
            error: unsafe { library.function(c"archive_error_string")? },
            format: unsafe { library.function(c"archive_format")? },
            filter: unsafe { library.function(c"archive_filter_code")? },
            utf8: unsafe { library.function(c"archive_entry_pathname_utf8")? },
            name: unsafe { library.function(c"archive_entry_pathname")? },
            mode: unsafe { library.function(c"archive_entry_filetype")? },
            _library: library,
        })
    }
}

pub(crate) struct Archive<'a> {
    api: &'a Api,
    handle: *mut c_void,
    _bytes: PhantomData<&'a [u8]>,
}

impl Drop for Archive<'_> {
    fn drop(&mut self) {
        unsafe {
            (self.api.free)(self.handle);
        }
    }
}

impl<'a> Archive<'a> {
    pub(crate) fn open(api: &'a Api, bytes: &'a [u8]) -> Result<Option<Self>> {
        let handle = unsafe { (api.new)() };
        ensure!(!handle.is_null(), "Archive allocation failed");
        let archive = Self {
            api,
            handle,
            _bytes: PhantomData,
        };
        unsafe {
            (api.filters)(handle);
            (api.formats)(handle);
            (api.raw)(handle);
        }
        let opened =
            unsafe { (api.open)(handle, bytes.as_ptr().cast(), bytes.len()) };
        if opened < -20 {
            return Ok(None);
        }
        Ok(Some(archive))
    }

    fn error(&self) -> String {
        let error = unsafe { (self.api.error)(self.handle) };
        if error.is_null() {
            "Archive decoder failed without diagnostics".into()
        } else {
            unsafe { CStr::from_ptr(error) }
                .to_string_lossy()
                .into_owned()
        }
    }

    pub(crate) fn next(&mut self) -> Result<Option<(String, bool)>> {
        let mut entry = ptr::null_mut();
        let status = unsafe { (self.api.next)(self.handle, &mut entry) };
        if status == 1 {
            return Ok(None);
        }
        if unsafe { (self.api.format)(self.handle) } == 0x90000
            && unsafe { (self.api.filter)(self.handle, 0) } == 0
        {
            return Ok(None);
        }
        if status < -20 && unsafe { (self.api.format)(self.handle) } == 0 {
            return Ok(None);
        }
        ensure!(status >= -20 && !entry.is_null(), "{}", self.error());
        let mut name = unsafe { (self.api.utf8)(entry) };
        if name.is_null() {
            name = unsafe { (self.api.name)(entry) };
        }
        ensure!(!name.is_null(), "Archive entry has no name");
        let name = unsafe { CStr::from_ptr(name) }
            .to_string_lossy()
            .into_owned();
        Ok(Some((
            name,
            unsafe { (self.api.mode)(entry) } as u32 & 0o170000 == 0o040000,
        )))
    }

    pub(crate) fn bytes(&mut self) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let length = unsafe {
                (self.api.data)(
                    self.handle,
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                )
            };
            ensure!(length >= 0, "{}", self.error());
            if length == 0 {
                return Ok(bytes);
            }
            let length = usize::try_from(length)?;
            ensure!(
                length <= buffer.len(),
                "Archive decoder returned an invalid length"
            );
            bytes.try_reserve(length)?;
            bytes.extend_from_slice(&buffer[..length]);
        }
    }
}

pub(crate) async fn frame(value: Frame) -> Result<()> {
    let mut bytes = serde_json::to_vec(&value)?;
    bytes.push(b'\n');
    write(&bytes).await?;
    Ok(())
}

async fn decode(input: Input, bytes: &[u8]) -> Result<()> {
    let api = Api::load(&input.library)?;
    let Some(mut archive) = Archive::open(&api, bytes)? else {
        ensure!(
            matches!(input.operation, Operation::Inspect),
            "Address component is not a supported archive"
        );
        return Ok(());
    };
    while let Some((name, directory)) = archive.next()? {
        if directory {
            continue;
        }
        if let Operation::Read { member } = &input.operation {
            if member != &name {
                continue;
            }
        }
        match archive.bytes() {
            Ok(bytes) => {
                frame(Frame::Member {
                    name,
                    bytes: bytes.len().try_into()?,
                    error: None,
                })
                .await?;
                write(&bytes).await?;
            }
            Err(error) => {
                frame(Frame::Member {
                    name,
                    bytes: 0,
                    error: Some(error.to_string()),
                })
                .await?
            }
        }
        if matches!(input.operation, Operation::Read { .. }) {
            return Ok(());
        }
    }
    ensure!(
        matches!(input.operation, Operation::Inspect),
        "Archive member not found"
    );
    Ok(())
}

/// One request per owned process; payload bytes never become filesystem paths.
pub async fn serve() -> wasm_direct_core::result::Result<()> {
    let work: Result<()> = async {
        let mut bytes = Vec::new();
        loop {
            match builtins::pipe::read(0, &mut bytes, 65_536, true).await {
                Ok(0) => break,
                Ok(_) => {}
                Err(error) if *error.kind() == ErrorKind::BrokenPipe => break,
                Err(error) => return Err(error.into()),
            }
        }
        let end = bytes
            .iter()
            .position(|byte| *byte == b'\n')
            .context("Archive input header absent")?;
        ensure!(
            end <= 16 * 1024 * 1024,
            "Archive input header exceeds the frame limit"
        );
        let input: Input = serde_json::from_slice(&bytes[..end])?;
        ensure!(
            input.bytes == (bytes.len() - end - 1) as u64,
            "Archive input payload length differs"
        );
        let error = decode(input, &bytes[end + 1..])
            .await
            .err()
            .map(|error| format!("{error:#}"));
        frame(Frame::End { error }).await
    }
    .await;
    work.map_err(|error| wasm_direct_core::error::error!(Other, "{error:#}"))
}
