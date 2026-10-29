#[cfg(windows)]
pub mod activation;
mod consts;
mod diagnostics;
pub(crate) use diagnostics::{DIAGNOSTIC_PATH, DiagnosticRecord};
pub use diagnostics::{DiagnosticLevel, DiagnosticOptions, Diagnostics};
#[cfg(feature = "lifecycle")]
mod icon;
mod identity;
pub use identity::{machine_id, volume_name};
mod environment;
mod executable;
#[cfg(unix)]
mod permissions;
#[cfg(unix)]
pub(crate) use permissions::owner as owner_permissions;
#[cfg(windows)]
pub mod package;
pub use environment::Environment;
pub use executable::executable;
pub(crate) mod path;
#[cfg(all(windows, feature = "lifecycle"))]
pub mod tray;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{Host, logs};

use crate::Settings;
#[cfg(windows)]
use alloc::{format, string::ToString};
use alloc::{string::String, vec::Vec};
use wasm_direct_core::{error::ErrorKind, path::PathBuf, result::Result};

pub fn native_path(path: &std::path::Path) -> Result<PathBuf> {
    let value = path.to_str().ok_or(ErrorKind::InvalidData)?;
    #[cfg(windows)]
    let value = {
        let value = value.replace('\\', "/");
        if let Some(value) = value.strip_prefix("//?/UNC/") {
            format!("//{value}")
        } else {
            value.strip_prefix("//?/").unwrap_or(&value).to_string()
        }
    };
    PathBuf::try_from(&*value)
}

pub const OS: &str = if cfg!(target_os = "windows") {
    "windows"
} else if cfg!(target_os = "macos") {
    "macos"
} else {
    "linux"
};

// 교시: "추가 교시하기 전까지 WSL 는 컨트롤러 관여 금지다."
pub fn default_listen() -> core::net::SocketAddr {
    (core::net::Ipv4Addr::LOCALHOST, crate::consts::LISTEN_PORT).into()
}

pub const ARCH: &str = if cfg!(target_arch = "x86_64") {
    "x86_64"
} else if cfg!(target_arch = "aarch64") {
    "aarch64"
} else if cfg!(target_arch = "x86") {
    "x86"
} else if cfg!(target_arch = "arm") {
    "arm"
} else {
    "unknown"
};

#[cfg(unix)]
pub(crate) type EnvironmentUnit = u8;
#[cfg(windows)]
pub(crate) type EnvironmentUnit = u16;

#[cfg(unix)]
pub(crate) fn environment(
    name: &core::ffi::CStr,
) -> Option<Vec<EnvironmentUnit>> {
    // SAFETY: The process environment is not modified by this adapter.
    let value = unsafe { libc::getenv(name.as_ptr()) };
    if value.is_null() {
        return None;
    }
    Some(
        unsafe { core::ffi::CStr::from_ptr(value) }
            .to_bytes()
            .to_vec(),
    )
}

#[cfg(windows)]
pub(crate) fn environment(
    name: &core::ffi::CStr,
) -> Option<Vec<EnvironmentUnit>> {
    use windows_sys::Win32::System::Environment::GetEnvironmentVariableW;

    let name = name.to_str().ok()?;
    let name = name.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
    let mut value = [0u16; 32768];
    // SAFETY: both UTF-16 buffers remain live for the synchronous call.
    let count = unsafe {
        GetEnvironmentVariableW(
            name.as_ptr(),
            value.as_mut_ptr(),
            value.len() as u32,
        )
    } as usize;
    if count == 0 || count >= value.len() {
        return None;
    }
    Some(value[..count].to_vec())
}

pub(crate) fn variable(name: &core::ffi::CStr) -> Option<String> {
    let value = environment(name)?;
    #[cfg(windows)]
    let value = String::from_utf16(&value).ok()?;
    #[cfg(unix)]
    let value = String::from_utf8(value).ok()?;
    (!value.is_empty()).then_some(value)
}

#[cfg(target_os = "linux")]
pub(crate) async fn link(
    path: &wasm_direct_core::path::Path,
) -> Result<String> {
    let mut bytes = alloc::vec![0; 256];
    loop {
        // Submit. Acquire both pointers again after each buffer resize.
        let count = unsafe {
            wasm_direct_core::builtins::fs::read_link_raw(
                path.as_ptr(),
                path.len_with_nul() as u64,
                bytes.as_mut_ptr().cast(),
                bytes.len() as u64,
            )
            .await?
        };
        let count =
            usize::try_from(count).map_err(|_| ErrorKind::InvalidData)?;
        if count > bytes.len() {
            return Err(ErrorKind::InvalidData.into());
        }
        if count < bytes.len() {
            bytes.truncate(count);
            return String::from_utf8(bytes)
                .map_err(|_| ErrorKind::InvalidData.into());
        }
        let length =
            bytes.len().checked_mul(2).ok_or(ErrorKind::OutOfMemory)?;
        bytes.resize(length, 0);
    }
}

pub(crate) async fn absolute_path(path: &str) -> Result<PathBuf> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::GetFullPathNameW;
        if path.contains('\0') {
            return Err(ErrorKind::InvalidInput.into());
        }
        let path = path.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
        let mut output = [0; 32768];
        // SAFETY: the path and output remain owned through lexical expansion.
        let count = unsafe {
            GetFullPathNameW(
                path.as_ptr(),
                output.len() as u32,
                output.as_mut_ptr(),
                core::ptr::null_mut(),
            )
        } as usize;
        if count == 0 || count >= output.len() {
            return Err(ErrorKind::InvalidInput.into());
        }
        let value = String::from_utf16(&output[..count])
            .map_err(|_| ErrorKind::InvalidData)?;
        PathBuf::try_from(value)
    }
    #[cfg(unix)]
    {
        #[cfg(target_os = "linux")]
        let directory = link(&PathBuf::try_from("/proc/self/cwd")?).await?;
        #[cfg(not(target_os = "linux"))]
        let directory: String = {
            let mut bytes = alloc::vec![0; 256];
            loop {
                // SAFETY: the output buffer has the declared capacity.
                if !unsafe {
                    libc::getcwd(bytes.as_mut_ptr().cast(), bytes.len())
                }
                .is_null()
                {
                    let value = core::ffi::CStr::from_bytes_until_nul(&bytes)
                        .map_err(|_| ErrorKind::InvalidData)?;
                    break value
                        .to_str()
                        .map_err(|_| ErrorKind::InvalidData)?
                        .into();
                }
                let code = unsafe { *libc::__error() };
                if code != libc::ERANGE {
                    let kind = match code {
                        libc::EACCES | libc::EPERM => {
                            ErrorKind::PermissionDenied
                        }
                        libc::ENOENT => ErrorKind::NotFound,
                        libc::ENOMEM => ErrorKind::OutOfMemory,
                        libc::ENAMETOOLONG => ErrorKind::InvalidFilename,
                        _ => ErrorKind::Other,
                    };
                    return Err(kind.into());
                }
                let length =
                    bytes.len().checked_mul(2).ok_or(ErrorKind::OutOfMemory)?;
                bytes.resize(length, 0);
            }
        };
        Ok(PathBuf::try_from(directory)?.join(path))
    }
}

pub async fn hostname() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        polylogy_probe::sysfs::proc_text("/proc/sys/kernel/hostname").await
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::SystemInformation::{
            ComputerNameDnsHostname, GetComputerNameExW,
        };
        let mut name = [0u16; 256];
        let mut length = name.len() as u32;
        // SAFETY: the output buffer has the declared capacity.
        let result = unsafe {
            GetComputerNameExW(
                ComputerNameDnsHostname,
                name.as_mut_ptr(),
                &mut length,
            )
        };
        if result == 0 || length as usize > name.len() {
            return None;
        }
        String::from_utf16(&name[..length as usize]).ok()
    }
    #[cfg(target_os = "macos")]
    {
        let mut name = [0u8; 256];
        // SAFETY: the output buffer has the declared capacity.
        if unsafe { libc::gethostname(name.as_mut_ptr().cast(), name.len()) }
            != 0
        {
            return None;
        }
        let name = core::ffi::CStr::from_bytes_until_nul(&name).ok()?;
        name.to_str().ok().map(String::from)
    }
}

// The existing Unix signal adapter is retained until its OS lifecycle work.
#[cfg(unix)]
static STOP: core::sync::atomic::AtomicPtr<core::sync::atomic::AtomicBool> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

#[cfg(unix)]
fn request_stop() {
    let flag = STOP.load(core::sync::atomic::Ordering::Relaxed);
    // SAFETY: install_stop_handler retains the previous Unix adapter lifetime.
    if let Some(flag) = unsafe { flag.as_ref() } {
        flag.store(true, core::sync::atomic::Ordering::Release);
    }
}

#[cfg(unix)]
extern "C" fn signal_stop(_signal: i32) {
    request_stop();
}

#[cfg(unix)]
pub fn install_stop_handler(settings: &Settings) -> Result<()> {
    let retained =
        alloc::sync::Arc::into_raw(settings.shutdown.legacy().clone())
            .cast_mut();
    STOP.store(retained, core::sync::atomic::Ordering::Release);
    unsafe {
        let mut action: libc::sigaction = core::mem::zeroed();
        action.sa_sigaction = signal_stop as *const () as usize;
        libc::sigemptyset(&mut action.sa_mask);
        for signal in [libc::SIGINT, libc::SIGQUIT, libc::SIGTERM] {
            if libc::sigaction(signal, &action, core::ptr::null_mut()) < 0 {
                return Err(wasm_direct_core::error::Error::last_os_error());
            }
        }
    }
    Ok(())
}

pub async fn open(settings: &Settings, url: &str) -> Result<()> {
    use wasm_direct_core::builtins::process;

    // 교시: "트레이 메뉴는 \"Open\" (콘솔 열기), \"About\", \"Stop\" 을
    // 순서대로 두어야 한다."
    // The shell accepts the URL as one quoted eDMA process argument.
    let arguments = [url];
    let program = settings
        .tools()
        .resolve(consts::URL_OPENER)
        .await
        .ok_or(ErrorKind::NotFound)?;
    let path = native_path(std::path::Path::new(&program))?;
    let directory = path.parent().ok_or(ErrorKind::InvalidInput)?;
    let handle =
        process::spawn(&program, &arguments, directory, "", "").await?;
    // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며,
    // 예외는 없다."
    // Keep the app activation alive until Windows has dispatched the URL.
    #[cfg(windows)]
    {
        while process::status(handle).await? == consts::PROCESS_RUNNING {
            wasm_direct_core::builtins::time::sleep(
                core::time::Duration::from_millis(
                    consts::OPEN_POLL_MILLISECONDS,
                ),
            )
            .await?;
        }
        // 교시: "트레이 메뉴는 \"Open\" (콘솔 열기), \"About\", \"Stop\" 을
        // 순서대로 두어야 한다."
        // Explorer completes its handoff to the browser before handle release.
        process::release(handle).await
    }
    #[cfg(not(windows))]
    match process::status(handle).await? {
        -1 => Ok(()),
        0 => process::release(handle).await,
        code => {
            process::release(handle).await?;
            wasm_direct_core::error::bail!(Other, "browser opener exits {code}")
        }
    }
}
