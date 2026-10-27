extern crate alloc;

use alloc::vec::Vec;
use core::{
    ptr, str,
    sync::atomic::{AtomicU64, Ordering},
};

use windows_sys::Win32::{
    Foundation::{
        CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, GENERIC_READ,
        GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
        WAIT_TIMEOUT,
    },
    Security::SECURITY_ATTRIBUTES,
    Storage::FileSystem::{
        CREATE_ALWAYS, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    },
    System::Threading::{
        CREATE_NO_WINDOW, CreateProcessW, DeleteProcThreadAttributeList,
        EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess, GetExitCodeProcess,
        GetProcessId, InitializeProcThreadAttributeList,
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION,
        STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW, TerminateProcess,
        UpdateProcThreadAttribute, WaitForSingleObject,
    },
};

use crate::{
    dylib::abi::CURRENT_GUEST,
    edma::link::LinkOptions,
    error::{ErrorKind, bail},
    primitive::{Primitive, ShortPrimitive, U64Primitive},
    result::Result,
};

impl crate::builtins::process::Process for super::LocalIocp {
    const __RELEASE_OPTIONS: LinkOptions = LinkOptions::FORCE_BLOCKING;
    const __SPAWN_RAW_OPTIONS: LinkOptions = LinkOptions::FORCE_BLOCKING;
    const __STATUS_OPTIONS: LinkOptions = LinkOptions::FORCE_BLOCKING;
    const __TERMINATE_OPTIONS: LinkOptions = LinkOptions::FORCE_BLOCKING;
    const __WAIT_OPTIONS: LinkOptions = LinkOptions::FORCE_BLOCKING;

    #[inline]
    async unsafe fn spawn_raw(
        &self,
        program_ptr: *const u8,
        program_len: u64,
        argv_ptr: *const u8,
        argv_len: u64,
        cwd_ptr: *const u8,
        cwd_len: u64,
        stdout_ptr: *const u8,
        stdout_len: u64,
        stderr_ptr: *const u8,
        stderr_len: u64,
    ) -> Result<u64> {
        unsafe {
            self::spawn_raw(
                program_ptr,
                program_len,
                argv_ptr,
                argv_len,
                cwd_ptr,
                cwd_len,
                stdout_ptr,
                stdout_len,
                stderr_ptr,
                stderr_len,
            )
        }
    }

    #[inline]
    async fn status(&self, id: u64) -> Result<i32> {
        self::status(id)
    }

    #[inline]
    async fn wait(&self, id: u64, timeout_ms: u32) -> Result<i32> {
        self::wait(id, timeout_ms)
    }

    #[inline]
    async fn terminate(&self, id: u64) -> Result<()> {
        self::terminate(id)
    }

    #[inline]
    async fn release(&self, id: u64) -> Result<()> {
        self::release(id)
    }
}

#[inline]
unsafe fn guest_bytes<'a>(
    ptr: *const u8,
    len: u64,
    max: u64,
) -> Result<&'a [u8]> {
    if len > max {
        bail!(InvalidInput, "process input exceeds its limit");
    }
    if len == 0 {
        return Ok(&[]);
    }
    unsafe { CURRENT_GUEST.map_slice_with_ptr(ptr, len) }
}

#[inline]
unsafe fn guest_string<'a>(ptr: *const u8, len: u64) -> Result<&'a str> {
    let bytes = unsafe { guest_bytes(ptr, len, 4096)? };
    if bytes.contains(&0) {
        bail!(InvalidInput, "process path contains a NUL byte");
    }
    core::str::from_utf8(bytes).map_err(Into::into)
}

#[inline]
pub(crate) unsafe fn spawn_raw(
    program_ptr: *const u8,
    program_len: u64,
    argv_ptr: *const u8,
    argv_len: u64,
    cwd_ptr: *const u8,
    cwd_len: u64,
    stdout_ptr: *const u8,
    stdout_len: u64,
    stderr_ptr: *const u8,
    stderr_len: u64,
) -> Result<u64> {
    let program = unsafe { guest_string(program_ptr, program_len)? };
    let argv = unsafe { guest_bytes(argv_ptr, argv_len, 65_536)? };
    let cwd = unsafe { guest_string(cwd_ptr, cwd_len)? };
    let stdout = unsafe { guest_string(stdout_ptr, stdout_len)? };
    let stderr = unsafe { guest_string(stderr_ptr, stderr_len)? };
    if program.is_empty() || cwd.is_empty() {
        bail!(InvalidInput, "process program or directory is empty");
    }
    if !argv.is_empty() && argv.last() != Some(&0) {
        bail!(InvalidInput, "process argument vector is malformed");
    }
    spawn_host(program, argv, cwd, stdout, stderr)
}

static NUM_PROCESSES: AtomicU64 = AtomicU64::new(0);

fn spawn_host(
    program: &str,
    argv: &[u8],
    cwd: &str,
    stdout: &str,
    stderr: &str,
) -> Result<u64> {
    let mut args = Vec::new();
    if !argv.is_empty() {
        for arg in argv[..argv.len() - 1].split(|byte| *byte == 0) {
            if args.len() >= 128 || arg.len() > 16_384 {
                bail!(
                    InvalidInput,
                    "process argument vector exceeds its limit"
                );
            }
            args.push(str::from_utf8(arg)?);
        }
    }

    let mut command = Vec::new();
    for arg in core::iter::once(program).chain(args) {
        if !command.is_empty() {
            command.push(32);
        }
        command.push(34);
        let mut slashes = 0;
        for unit in arg.encode_utf16() {
            if unit == 92 {
                slashes += 1;
                continue;
            }
            let count = if unit == 34 { slashes * 2 + 1 } else { slashes };
            command.extend(core::iter::repeat_n(92, count));
            command.push(unit);
            slashes = 0;
        }
        command.extend(core::iter::repeat_n(92, slashes * 2));
        command.push(34);
    }
    command.push(0);
    if command.len() > 32_767 {
        bail!(InvalidInput, "process argument vector exceeds its limit");
    }
    let program: Vec<u16> = program.encode_utf16().chain(Some(0)).collect();
    let cwd: Vec<u16> = cwd.encode_utf16().chain(Some(0)).collect();
    if NUM_PROCESSES
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
            (value < 128).then_some(value + 1)
        })
        .is_err()
    {
        bail!(ResourceBusy, "process eDMA handle table is full");
    }

    let mut handles = Vec::with_capacity(3);
    let result = (|| -> Result<u64> {
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>().try_to_u32().unwrap(),
            lpSecurityDescriptor: ptr::null_mut(),
            bInheritHandle: 1,
        };
        for (index, path) in ["", stdout, stderr].into_iter().enumerate() {
            let path = if path.is_empty() { "NUL" } else { path };
            let disposition = if path == "NUL" {
                OPEN_EXISTING
            } else {
                CREATE_ALWAYS
            };
            let path: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
            let access = if index == 0 {
                GENERIC_READ
            } else {
                GENERIC_WRITE
            };
            let handle = unsafe {
                CreateFileW(
                    path.as_ptr(),
                    access,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    &attributes,
                    disposition,
                    FILE_ATTRIBUTE_NORMAL,
                    ptr::null_mut(),
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                return Err(super::iocp::last_error());
            }
            handles.push(handle);
        }
        let mut size = 0;
        unsafe {
            InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut size)
        };
        if size == 0 {
            return Err(super::iocp::last_error());
        }
        let mut attributes =
            alloc::vec![0usize; size.div_ceil(size_of::<usize>())];
        let attributes = attributes.as_mut_ptr().cast();
        if unsafe {
            InitializeProcThreadAttributeList(attributes, 1, 0, &mut size)
        } == 0
        {
            return Err(super::iocp::last_error());
        }
        if unsafe {
            UpdateProcThreadAttribute(
                attributes,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST.to_usize(),
                handles.as_ptr().cast(),
                core::mem::size_of_val(handles.as_slice()),
                ptr::null_mut(),
                ptr::null(),
            )
        } == 0
        {
            let error = super::iocp::last_error();
            unsafe { DeleteProcThreadAttributeList(attributes) };
            return Err(error);
        }
        let startup = STARTUPINFOEXW {
            StartupInfo: STARTUPINFOW {
                cb: size_of::<STARTUPINFOEXW>().try_to_u32().unwrap(),
                dwFlags: STARTF_USESTDHANDLES,
                hStdInput: handles[0],
                hStdOutput: handles[1],
                hStdError: handles[2],
                ..unsafe { core::mem::zeroed() }
            },
            lpAttributeList: attributes,
        };
        let mut child: PROCESS_INFORMATION = unsafe { core::mem::zeroed() };
        let ret = unsafe {
            CreateProcessW(
                program.as_ptr(),
                command.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                1,
                CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
                ptr::null(),
                cwd.as_ptr(),
                &startup.StartupInfo,
                &mut child,
            )
        };
        let result = if ret == 0 {
            Err(super::iocp::last_error())
        } else {
            unsafe { CloseHandle(child.hThread) };
            Ok(child.hProcess.addr().to_u64())
        };
        unsafe { DeleteProcThreadAttributeList(attributes) };
        result
    })();
    for handle in handles {
        unsafe { CloseHandle(handle) };
    }
    if result.is_err() {
        NUM_PROCESSES.fetch_sub(1, Ordering::Relaxed);
    }
    result
}

#[inline]
fn with_process<F, R>(id: u64, f: F) -> Result<R>
where
    F: FnOnce(HANDLE) -> Result<R>,
    R: 'static,
{
    let id = id.try_to_i32().ok_or(ErrorKind::NotFound)?;
    let id = id.cast_unsigned().to_usize();
    let current = unsafe { GetCurrentProcess() };
    let mut handle = ptr::null_mut();
    let ret = unsafe {
        DuplicateHandle(
            current,
            ptr::without_provenance_mut(id),
            current,
            &mut handle,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ret == 0 {
        return Err(ErrorKind::NotFound.into());
    }
    let result = if unsafe { GetProcessId(handle) } == 0 {
        Err(ErrorKind::NotFound.into())
    } else {
        f(handle)
    };
    unsafe { CloseHandle(handle) };
    result
}

#[inline]
pub(crate) fn status(id: u64) -> Result<i32> {
    with_process(id, |handle| {
        match unsafe { WaitForSingleObject(handle, 0) } {
            WAIT_TIMEOUT => Ok(-1),
            WAIT_OBJECT_0 => {
                let mut code = 0;
                if unsafe { GetExitCodeProcess(handle, &mut code) } == 0 {
                    return Err(super::iocp::last_error());
                }
                Ok(code.cast_signed())
            }
            _ => Err(super::iocp::last_error()),
        }
    })
}

#[inline]
pub(crate) fn wait(id: u64, timeout_ms: u32) -> Result<i32> {
    if timeout_ms > 120_000 {
        bail!(InvalidInput, "process wait deadline exceeds its limit");
    }
    with_process(id, |handle| {
        match unsafe { WaitForSingleObject(handle, timeout_ms) } {
            WAIT_TIMEOUT => {
                bail!(TimedOut, "process wait deadline reached")
            }
            WAIT_OBJECT_0 => {
                let mut code = 0;
                if unsafe { GetExitCodeProcess(handle, &mut code) } == 0 {
                    return Err(super::iocp::last_error());
                }
                Ok(code.cast_signed())
            }
            _ => Err(super::iocp::last_error()),
        }
    })
}

#[inline]
pub(crate) fn terminate(id: u64) -> Result<()> {
    with_process(id, |handle| {
        match unsafe { WaitForSingleObject(handle, 0) } {
            WAIT_OBJECT_0 => return Ok(()),
            WAIT_TIMEOUT => {}
            _ => return Err(super::iocp::last_error()),
        }
        if unsafe { TerminateProcess(handle, (-2i32).cast_unsigned()) } == 0 {
            return Err(super::iocp::last_error());
        }
        if unsafe { WaitForSingleObject(handle, u32::MAX) } != WAIT_OBJECT_0 {
            return Err(super::iocp::last_error());
        }
        Ok(())
    })
}

#[inline]
pub(crate) fn release(id: u64) -> Result<()> {
    with_process(id, |handle| {
        match unsafe { WaitForSingleObject(handle, 0) } {
            WAIT_TIMEOUT => bail!(ResourceBusy, "process is still running"),
            WAIT_OBJECT_0 => {}
            _ => return Err(super::iocp::last_error()),
        }
        let id = id.try_to_usize().ok_or(ErrorKind::NotFound)?;
        if unsafe { CloseHandle(ptr::without_provenance_mut(id)) } == 0 {
            return Err(ErrorKind::NotFound.into());
        }
        NUM_PROCESSES.fetch_sub(1, Ordering::Relaxed);
        Ok(())
    })
}
