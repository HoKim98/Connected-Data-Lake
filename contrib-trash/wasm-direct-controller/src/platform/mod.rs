#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub mod activation;
mod consts;
#[cfg(all(
    target_os = "linux",
    any(feature = "inventory", feature = "filesystem", feature = "desktop")
))]
pub(crate) mod credentials;
pub use consts::{ARCH, OS};
mod diagnostics;
pub(crate) use diagnostics::{DIAGNOSTIC_PATH, DiagnosticRecord};
pub use diagnostics::{DiagnosticLevel, DiagnosticOptions, Diagnostics};
#[cfg(any(
    feature = "lifecycle",
    all(any(target_os = "linux", target_os = "macos"), feature = "desktop")
))]
mod icon;
mod identity;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use identity::machine_uuid;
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
#[cfg(all(target_os = "linux", feature = "desktop"))]
pub mod tray_linux;
#[cfg(all(target_os = "macos", feature = "desktop"))]
pub mod tray_macos;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{Host, logs};

use crate::Settings;
#[cfg(windows)]
use alloc::{format, string::ToString};
use alloc::{string::String, vec::Vec};
use wasm_direct_core::{error::ErrorKind, path::PathBuf, result::Result};

pub fn native_path(value: &str) -> Result<PathBuf> {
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

// 교시: "추가 교시하기 전까지 WSL 는 컨트롤러 관여 금지다."
pub fn default_listen() -> core::net::SocketAddr {
    (core::net::Ipv4Addr::LOCALHOST, crate::consts::LISTEN_PORT).into()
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
    cfg_select! {
        windows => {
            use windows_sys::Win32::Storage::FileSystem::GetFullPathNameW;
            if path.contains('\0') {
                return Err(ErrorKind::InvalidInput.into());
            }
            let path = path.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
            let mut output = [0; 32768];
            // SAFETY: the path and output remain owned through lexical
            // expansion.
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
        unix => {
            // An absolute path names its own location from any working
            // directory.
            if path.starts_with('/') {
                return PathBuf::try_from(path);
            }
            let directory: String = cfg_select! {
                target_os = "linux" => {
                    link(&PathBuf::try_from("/proc/self/cwd")?).await?
                }
                _ => {{
                    let mut bytes = alloc::vec![0; 256];
                    loop {
                        // SAFETY: the output buffer has the declared capacity.
                        if !unsafe {
                            libc::getcwd(bytes.as_mut_ptr().cast(), bytes.len())
                        }
                        .is_null()
                        {
                            let value =
                                core::ffi::CStr::from_bytes_until_nul(&bytes)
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
                                libc::ENAMETOOLONG => {
                                    ErrorKind::InvalidFilename
                                }
                                _ => ErrorKind::Other,
                            };
                            return Err(kind.into());
                        }
                        let length = bytes
                            .len()
                            .checked_mul(2)
                            .ok_or(ErrorKind::OutOfMemory)?;
                        bytes.resize(length, 0);
                    }
                }},
            };
            Ok(PathBuf::try_from(directory)?.join(path))
        }
    }
}

pub async fn hostname() -> Option<String> {
    cfg_select! {
        target_os = "linux" => {
            polylogy_probe::sysfs::proc_text("/proc/sys/kernel/hostname").await
        }
        windows => {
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
        target_os = "macos" => {
            let mut name = [0u8; 256];
            // SAFETY: the output buffer has the declared capacity.
            if unsafe {
                libc::gethostname(name.as_mut_ptr().cast(), name.len())
            } != 0
            {
                return None;
            }
            let name = core::ffi::CStr::from_bytes_until_nul(&name).ok()?;
            name.to_str().ok().map(String::from)
        }
    }
}

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
// The stop signal reaches the queue of the shutdown interrupt owner.
#[cfg(all(unix, not(target_os = "macos")))]
static INTERRUPTS: core::sync::atomic::AtomicI32 =
    core::sync::atomic::AtomicI32::new(-1);

#[cfg(unix)]
fn request_stop(flag: *const core::sync::atomic::AtomicBool) {
    // SAFETY: install_stop_handler retains the previous Unix adapter lifetime.
    if let Some(flag) = unsafe { flag.as_ref() } {
        flag.store(true, core::sync::atomic::Ordering::Release);
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let queue = INTERRUPTS.load(core::sync::atomic::Ordering::Acquire);
        if queue >= 0 {
            // SAFETY: write is async-signal-safe, and the interrupt owner
            // keeps the queue open while it publishes the descriptor.
            unsafe {
                libc::write(
                    queue,
                    consts::INTERRUPT.as_ptr().cast(),
                    consts::INTERRUPT.len(),
                );
            }
        }
    }
    crate::http::closing();
}

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
// The interrupt owner publishes its queue for the stop signal handler.
#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) fn interrupts(queue: wasm_direct_core::fd::RawFd) {
    INTERRUPTS.store(queue, core::sync::atomic::Ordering::Release);
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    static _dispatch_source_type_signal: u8;
    fn dispatch_get_global_queue(
        identifier: isize,
        flags: usize,
    ) -> *mut core::ffi::c_void;
    fn dispatch_resume(object: *mut core::ffi::c_void);
    fn dispatch_set_context(
        object: *mut core::ffi::c_void,
        context: *mut core::ffi::c_void,
    );
    fn dispatch_source_create(
        kind: *const core::ffi::c_void,
        handle: usize,
        mask: usize,
        queue: *mut core::ffi::c_void,
    ) -> *mut core::ffi::c_void;
    fn dispatch_source_set_event_handler_f(
        source: *mut core::ffi::c_void,
        handler: extern "C" fn(*mut core::ffi::c_void),
    );
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
// Each dispatch signal source carries the stop state as its own context.
#[cfg(target_os = "macos")]
extern "C" fn signal_stop(context: *mut core::ffi::c_void) {
    request_stop(context.cast_const().cast());
}

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
// The Linux stop signal reaches the interrupt owner queue alone.
#[cfg(all(unix, not(target_os = "macos")))]
extern "C" fn signal_stop(_signal: i32) {
    request_stop(core::ptr::null());
}

#[cfg(unix)]
pub(crate) fn install_stop_handler(
    shutdown: &crate::shutdown::Signal,
) -> Result<()> {
    cfg_select! {
        target_os = "macos" => {
            let retained =
                alloc::sync::Arc::into_raw(shutdown.legacy().clone())
                    .cast_mut();
            // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며,
            // OS 의존성이 극도로 높은 경우 외엔 예외는 없다."
            // The ignored stop signals leave every eDMA wait of the resident
            // threads whole; launchd's SIGTERM reaches the stop state through
            // the kqueue signal source of a dispatch queue.
            for signal in [libc::SIGINT, libc::SIGQUIT, libc::SIGTERM] {
                unsafe {
                    if libc::signal(signal, libc::SIG_IGN) == libc::SIG_ERR {
                        return Err(
                            wasm_direct_core::error::Error::last_os_error(),
                        );
                    }
                    let source = dispatch_source_create(
                        (&raw const _dispatch_source_type_signal).cast(),
                        signal as usize,
                        0,
                        dispatch_get_global_queue(
                            consts::DISPATCH_QUEUE_PRIORITY_DEFAULT,
                            0,
                        ),
                    );
                    if source.is_null() {
                        return Err(
                            wasm_direct_core::error::Error::last_os_error(),
                        );
                    }
                    dispatch_set_context(source, retained.cast());
                    dispatch_source_set_event_handler_f(source, signal_stop);
                    dispatch_resume(source);
                }
            }
        }
        _ => unsafe {
            let _ = shutdown;
            let mut action: libc::sigaction = core::mem::zeroed();
            action.sa_sigaction = signal_stop as *const () as usize;
            libc::sigemptyset(&mut action.sa_mask);
            for signal in [libc::SIGINT, libc::SIGQUIT, libc::SIGTERM] {
                if libc::sigaction(signal, &action, core::ptr::null_mut()) < 0 {
                    return Err(wasm_direct_core::error::Error::last_os_error());
                }
            }
        },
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
    let path = native_path(&program)?;
    let directory = path.parent().ok_or(ErrorKind::InvalidInput)?;
    let handle =
        process::spawn(&program, &arguments, directory, "", "").await?;
    // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며,
    // OS 의존성이 극도로 높은 경우 외엔 예외는 없다."
    // Keep the app activation alive until Windows has dispatched the URL.
    #[cfg(windows)]
    {
        while process::status(handle).await? == consts::PROCESS_RUNNING {
            crate::time::delay(core::time::Duration::from_millis(
                consts::OPEN_POLL_MILLISECONDS,
            ))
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
