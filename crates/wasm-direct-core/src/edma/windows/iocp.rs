extern crate alloc;

use alloc::vec::Vec;
use core::{
    cell::UnsafeCell,
    ptr,
    sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering},
};

use windows_sys::Wdk::Storage::FileSystem::{
    FILE_COMPLETION_INFORMATION, FileReplaceCompletionInformation,
    NtSetInformationFile,
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_BROKEN_PIPE, ERROR_HANDLE_EOF, ERROR_IO_PENDING,
        GetLastError, HANDLE, INVALID_HANDLE_VALUE, RtlNtStatusToDosError,
    },
    Networking::WinSock::*,
    Storage::FileSystem::{
        LockFileEx, ReadFile, SetFileCompletionNotificationModes, UnlockFileEx,
        WriteFile,
    },
    System::{
        Console::{
            GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
        },
        IO::{
            CreateIoCompletionPort, GetQueuedCompletionStatusEx, OVERLAPPED,
            OVERLAPPED_ENTRY, PostQueuedCompletionStatus,
        },
        Threading::{CreateThread, WaitOnAddress, WakeByAddressAll},
    },
};

use crate::{
    error::{Error, ErrorKind},
    fd::RawFd,
    primitive::{Primitive, ShortPrimitive, SplitPrimitive},
    result::Result,
};

pub(super) enum Operation {
    Read,
    Write,
    Lock(u32),
    Unlock,
    Recv,
    RecvFrom(*mut SOCKADDR_IN, *mut i32),
    Send,
    Accept(Option<RawFd>),
    Connect(SOCKADDR_IN),
    Control(u32),
    Timeout(u64),
}

#[repr(C)]
pub(super) struct Entry {
    pub(super) overlapped: UnsafeCell<OVERLAPPED>,
    pub(super) key: u64,
    pub(super) port: usize,
    pub(super) ret: AtomicI32,
    pub(super) ready: *const AtomicBool,
    pub(super) operation: Operation,
    pub(super) fd: Option<RawFd>,
    pub(super) buf: Vec<u8>,
    pub(super) dst: *mut u8,
    pub(super) len: u32,
    pub(super) offset: u64,
}

impl Entry {
    #[inline]
    pub(super) fn new(
        operation: Operation,
        fd: Option<RawFd>,
        buf: Vec<u8>,
        dst: *mut u8,
        offset: u64,
        len: u32,
    ) -> Self {
        Self {
            overlapped: UnsafeCell::new(unsafe { core::mem::zeroed() }),
            key: 0,
            port: 0,
            ret: AtomicI32::new(0),
            ready: ptr::null(),
            operation,
            fd,
            buf,
            dst,
            len,
            offset,
        }
    }
}

impl Entry {
    #[inline]
    pub(super) fn submit(&self) -> Result<Option<i32>> {
        let fd = self.fd.ok_or(ErrorKind::InvalidInput)?;
        let native = handle(fd);
        let socket = matches!(
            self.operation,
            Operation::Accept(_)
                | Operation::Connect(_)
                | Operation::Recv
                | Operation::RecvFrom(..)
                | Operation::Send
        );
        let overlapped = self.overlapped.get();
        unsafe {
            (*overlapped).Anonymous.Anonymous.Offset = self.offset.low_half();
            (*overlapped).Anonymous.Anonymous.OffsetHigh =
                self.offset.high_half();
        }
        let mut bytes = 0;
        let success = match &self.operation {
            Operation::Recv | Operation::Send => {
                let buf = WSABUF {
                    len: self.len,
                    buf: self.dst,
                };
                let mut flags = 0;
                let ret = unsafe {
                    match self.operation {
                        Operation::Recv => WSARecv(
                            native.addr(),
                            &buf,
                            1,
                            &mut bytes,
                            &mut flags,
                            overlapped,
                            None,
                        ),
                        _ => WSASend(
                            native.addr(),
                            &buf,
                            1,
                            &mut bytes,
                            0,
                            overlapped,
                            None,
                        ),
                    }
                };
                ret == 0
            }
            Operation::RecvFrom(from, from_len) => {
                let buf = WSABUF {
                    len: self.len,
                    buf: self.dst,
                };
                let mut flags = 0;
                let ret = unsafe {
                    WSARecvFrom(
                        native.addr(),
                        &buf,
                        1,
                        &mut bytes,
                        &mut flags,
                        from.cast(),
                        *from_len,
                        overlapped,
                        None,
                    )
                };
                ret == 0
            }
            Operation::Read => unsafe {
                ReadFile(native, self.dst, self.len, &mut bytes, overlapped)
                    != 0
            },
            Operation::Write => unsafe {
                WriteFile(native, self.dst, self.len, &mut bytes, overlapped)
                    != 0
            },
            Operation::Lock(flags) => unsafe {
                LockFileEx(native, *flags, 0, u32::MAX, u32::MAX, overlapped)
                    != 0
            },
            Operation::Unlock => unsafe {
                UnlockFileEx(native, 0, u32::MAX, u32::MAX, overlapped) != 0
            },
            Operation::Control(code) => unsafe {
                windows_sys::Win32::System::IO::DeviceIoControl(
                    native,
                    *code,
                    self.buf.as_ptr().cast(),
                    self.buf
                        .len()
                        .try_to_u32()
                        .ok_or(ErrorKind::InvalidInput)?,
                    self.dst.cast(),
                    self.len,
                    &mut bytes,
                    overlapped,
                ) != 0
            },
            Operation::Accept(accepted) => unsafe {
                AcceptEx(
                    native.addr(),
                    handle(accepted.unwrap()).addr(),
                    self.buf.as_ptr().cast_mut().cast(),
                    0,
                    (size_of::<SOCKADDR_STORAGE>() + 16).try_to_u32().unwrap(),
                    (size_of::<SOCKADDR_STORAGE>() + 16).try_to_u32().unwrap(),
                    &mut bytes,
                    overlapped,
                ) != 0
            },
            Operation::Connect(address) => {
                let mut connect: LPFN_CONNECTEX = None;
                let ret = unsafe {
                    WSAIoctl(
                        native.addr(),
                        SIO_GET_EXTENSION_FUNCTION_POINTER,
                        ptr::from_ref(&WSAID_CONNECTEX).cast(),
                        size_of::<windows_sys::core::GUID>()
                            .try_to_u32()
                            .unwrap(),
                        ptr::from_mut(&mut connect).cast(),
                        size_of::<LPFN_CONNECTEX>().try_to_u32().unwrap(),
                        &mut bytes,
                        ptr::null_mut(),
                        None,
                    )
                };
                if ret != 0 {
                    return Err(from_error(
                        unsafe { WSAGetLastError() }.cast_unsigned(),
                    ));
                }
                let connect = connect.ok_or(ErrorKind::Unsupported)?;
                unsafe {
                    connect(
                        native.addr(),
                        ptr::from_ref(address).cast(),
                        size_of::<SOCKADDR_IN>().try_to_i32().unwrap(),
                        ptr::null(),
                        0,
                        &mut bytes,
                        overlapped,
                    ) != 0
                }
            }
            Operation::Timeout(_) => return Ok(None),
        };
        if !success {
            let code = if socket {
                unsafe { WSAGetLastError() }.cast_unsigned()
            } else {
                unsafe { GetLastError() }
            };
            if matches!(self.operation, Operation::Read | Operation::Recv)
                && matches!(code, ERROR_HANDLE_EOF | ERROR_BROKEN_PIPE)
            {
                return Ok(Some(0));
            }
            if code != ERROR_IO_PENDING {
                if matches!(self.operation, Operation::Lock(_)) && code == 33 {
                    return Err(ErrorKind::WouldBlock.into());
                }
                return Err(from_error(code));
            }
        }
        Ok(if success {
            Some(bytes.cast_signed())
        } else {
            None
        })
    }

    #[inline]
    pub(super) fn complete(&mut self, ret: i32) -> Result<i32> {
        if ret < 0 {
            if matches!(self.operation, Operation::Lock(_)) && ret == -33 {
                return Err(ErrorKind::WouldBlock.into());
            }
            if matches!(self.operation, Operation::Read | Operation::Recv)
                && matches!(
                    (-ret).cast_unsigned(),
                    ERROR_HANDLE_EOF | ERROR_BROKEN_PIPE
                )
            {
                return Ok(0);
            }
            return Err(from_error((-ret).cast_unsigned()));
        }
        match &mut self.operation {
            Operation::Accept(accepted) => {
                let listener = handle(self.fd.unwrap()).addr();
                let ret = unsafe {
                    setsockopt(
                        handle(accepted.unwrap()).addr(),
                        SOL_SOCKET,
                        SO_UPDATE_ACCEPT_CONTEXT,
                        ptr::from_ref(&listener).cast(),
                        size_of_val(&listener).try_to_i32().unwrap(),
                    )
                };
                if ret != 0 {
                    return Err(from_error(
                        unsafe { WSAGetLastError() }.cast_unsigned(),
                    ));
                }
                Ok(accepted.take().unwrap())
            }
            Operation::Connect(_) => {
                let ret = unsafe {
                    setsockopt(
                        handle(self.fd.unwrap()).addr(),
                        SOL_SOCKET,
                        SO_UPDATE_CONNECT_CONTEXT,
                        ptr::null(),
                        0,
                    )
                };
                if ret != 0 {
                    return Err(from_error(
                        unsafe { WSAGetLastError() }.cast_unsigned(),
                    ));
                }
                Ok(self.fd.take().unwrap())
            }
            _ => Ok(ret),
        }
    }
}

pub(super) fn from_error(code: u32) -> Error {
    let kind = match code {
        2 | 3 => ErrorKind::NotFound,
        5 | 10013 => ErrorKind::PermissionDenied,
        6 | 87 | 10022 | 10038 => ErrorKind::InvalidInput,
        8 | 14 => ErrorKind::OutOfMemory,
        32 | 33 | 170 => ErrorKind::ResourceBusy,
        38 => ErrorKind::UnexpectedEof,
        50 | 120 => ErrorKind::Unsupported,
        80 | 183 | 10048 => ErrorKind::AlreadyExists,
        109 | 232 | 233 => ErrorKind::BrokenPipe,
        995 | 10004 => ErrorKind::Interrupted,
        10035 => ErrorKind::WouldBlock,
        64 | 10054 => ErrorKind::ConnectionReset,
        10060 | 1460 => ErrorKind::TimedOut,
        10061 => ErrorKind::ConnectionRefused,
        _ => ErrorKind::Other,
    };
    kind.into()
}

#[inline]
pub(super) fn last_error() -> Error {
    from_error(unsafe { GetLastError() })
}

impl core::fmt::Debug for Entry {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Entry")
            .field("key", &self.key)
            .field("offset", &self.offset)
            .finish()
    }
}

#[inline]
pub(super) fn now() -> u64 {
    use windows_sys::Win32::System::Performance::{
        QueryPerformanceCounter, QueryPerformanceFrequency,
    };
    let mut counter = 0;
    let mut frequency = 0;
    // SAFETY: Valid output pointers; the performance counter is monotonic.
    unsafe {
        QueryPerformanceCounter(&mut counter);
        QueryPerformanceFrequency(&mut frequency);
    }
    let ticks = u128::from(counter.cast_unsigned()) * 1_000_000_000
        / u128::from(frequency.cast_unsigned());
    ticks.try_into().unwrap()
}

static PORT: AtomicUsize = AtomicUsize::new(0);
static ACTIVE: AtomicU64 = AtomicU64::new(0);
static RUNNING: AtomicBool = AtomicBool::new(false);
static DIRECT: AtomicUsize = AtomicUsize::new(0);

unsafe extern "system" fn wait(port: *mut core::ffi::c_void) -> u32 {
    while let value @ 1.. = DIRECT.load(Ordering::SeqCst) {
        unsafe {
            WaitOnAddress(
                ptr::from_ref(&DIRECT).cast(),
                ptr::from_ref(&value).cast(),
                size_of_val(&value),
                u32::MAX,
            );
        }
    }
    loop {
        if active() == 0 {
            RUNNING.store(false, Ordering::SeqCst);
            let local = sole_port();
            if local != 0 {
                unsafe {
                    PostQueuedCompletionStatus(
                        ptr::without_provenance_mut(local),
                        0,
                        0,
                        ptr::null_mut(),
                    )
                };
            }
            if active() > 1
                && let Err(error) = activate(port)
            {
                crate::tracing::warn!("failed to activate a port: {error}");
            }
            break;
        }
        let mut entries =
            [core::mem::MaybeUninit::<OVERLAPPED_ENTRY>::uninit(); 128];
        let mut removed = 0;
        let ret = unsafe {
            GetQueuedCompletionStatusEx(
                port,
                entries.as_mut_ptr().cast(),
                entries.len().try_to_u32().unwrap(),
                &mut removed,
                u32::MAX,
                0,
            )
        };
        if ret == 0 {
            crate::tracing::warn!("{}", last_error());
            continue;
        }
        for packet in &entries[..removed.to_usize()] {
            let packet = unsafe { packet.assume_init_ref() };
            let overlapped = packet.lpOverlapped;
            if overlapped.is_null() {
                continue;
            }
            let entry = unsafe { &*overlapped.cast::<Entry>() };
            let ret = if packet.Internal == 0 {
                packet.dwNumberOfBytesTransferred.cast_signed()
            } else {
                let status = (packet.Internal & u32::MAX.to_usize())
                    .try_to_u32()
                    .unwrap()
                    .cast_signed();
                -(unsafe { RtlNtStatusToDosError(status) }.cast_signed())
            };
            entry.ret.store(ret, Ordering::Release);
            unsafe { &*entry.ready }.store(true, Ordering::Release);

            unsafe {
                PostQueuedCompletionStatus(
                    ptr::without_provenance_mut(entry.port),
                    packet.dwNumberOfBytesTransferred,
                    0,
                    overlapped,
                );
            }
        }
        let single = active() == 1;
        if single {
            RUNNING.store(false, Ordering::SeqCst);
            let local = sole_port();
            if local != 0 {
                unsafe {
                    PostQueuedCompletionStatus(
                        ptr::without_provenance_mut(local),
                        0,
                        0,
                        ptr::null_mut(),
                    )
                };
            }
            if active() > 1
                && let Err(error) = activate(port)
            {
                crate::tracing::warn!("failed to activate a port: {error}");
            }
            break;
        }
    }
    0
}

#[inline]
pub(super) fn port() -> Result<HANDLE> {
    let port = PORT.load(Ordering::Acquire);
    if port != 0 {
        return Ok(ptr::without_provenance_mut(port));
    }
    let port = unsafe {
        CreateIoCompletionPort(INVALID_HANDLE_VALUE, ptr::null_mut(), 0, 1)
    };
    if port.is_null() {
        return Err(last_error());
    }
    match PORT.compare_exchange(
        0,
        port.addr(),
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => Ok(port),
        Err(current) => {
            unsafe { CloseHandle(port) };
            Ok(ptr::without_provenance_mut(current))
        }
    }
}

#[inline]
pub(super) fn attach(handle: HANDLE) -> Result<RawFd> {
    let fd = handle.addr().try_to_i32();
    let fd = match fd {
        Some(fd) => fd,
        None => return Err(ErrorKind::InvalidInput.into()),
    };
    let ret = unsafe { SetFileCompletionNotificationModes(handle, 1) };
    if ret == 0 {
        return Err(last_error());
    }
    let ret = unsafe { CreateIoCompletionPort(handle, port()?, 0, 0) };
    if ret.is_null() {
        return Err(last_error());
    }
    Ok(fd)
}

/// [`attach`] for a handle another process opened and handed this one,
/// whose file object stands bound to the completion port of that process:
/// the binding is replaced with the port of this one.
#[inline]
pub(super) fn adopt(handle: HANDLE) -> Result<RawFd> {
    let fd = handle.addr().try_to_i32();
    let fd = match fd {
        Some(fd) => fd,
        None => return Err(ErrorKind::InvalidInput.into()),
    };
    let ret = unsafe { SetFileCompletionNotificationModes(handle, 1) };
    if ret == 0 {
        return Err(last_error());
    }
    let information = FILE_COMPLETION_INFORMATION {
        Port: port()?,
        Key: ptr::null_mut(),
    };
    let mut status = unsafe { core::mem::zeroed() };
    let ret = unsafe {
        NtSetInformationFile(
            handle,
            &mut status,
            ptr::from_ref(&information).cast(),
            size_of_val(&information).try_to_u32().unwrap(),
            FileReplaceCompletionInformation,
        )
    };
    if ret < 0 {
        return Err(from_error(unsafe { RtlNtStatusToDosError(ret) }));
    }
    Ok(fd)
}

#[inline]
pub(super) fn handle(fd: RawFd) -> HANDLE {
    match fd {
        0..=2 => unsafe {
            GetStdHandle(match fd {
                0 => STD_INPUT_HANDLE,
                1 => STD_OUTPUT_HANDLE,
                _ => STD_ERROR_HANDLE,
            })
        },
        _ => ptr::without_provenance_mut(fd.cast_unsigned().to_usize()),
    }
}

#[inline]
pub(super) fn is_socket(fd: RawFd) -> bool {
    let mut socket_type = 0i32;
    let mut len = size_of_val(&socket_type).try_to_i32().unwrap();
    unsafe {
        getsockopt(
            handle(fd).addr(),
            SOL_SOCKET,
            SO_TYPE,
            ptr::from_mut(&mut socket_type).cast(),
            &mut len,
        ) == 0
    }
}

impl Entry {
    pub(super) fn reset(&mut self) {
        let fd = match self.operation {
            Operation::Accept(ref mut fd) => fd.take(),
            Operation::Connect(_) => self.fd.take(),
            _ => None,
        };
        if let Some(fd) = fd {
            unsafe {
                closesocket(handle(fd).addr());
                WSACleanup();
            }
        }
        self.operation = Operation::Timeout(0);
        self.fd = None;
        self.buf.clear();
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.reset();
    }
}

#[inline]
fn activate(port: HANDLE) -> Result<()> {
    if RUNNING
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Ok(());
    }
    unsafe { PostQueuedCompletionStatus(port, 0, 0, ptr::null_mut()) };
    let thread = unsafe {
        CreateThread(ptr::null(), 0, Some(wait), port, 0, ptr::null_mut())
    };
    if thread.is_null() {
        let error = last_error();
        RUNNING.store(false, Ordering::SeqCst);
        return Err(error);
    }
    unsafe { CloseHandle(thread) };
    Ok(())
}

#[inline]
pub(super) fn start(local: HANDLE) -> Result<()> {
    let port = port()?;
    let local = local.addr().try_to_u32().ok_or(ErrorKind::InvalidInput)?;
    let previous = ACTIVE
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |value| {
            Some(
                ((value >> 32) + 1) << 32
                    | ((value & u64::from(u32::MAX)) ^ u64::from(local)),
            )
        })
        .unwrap();
    if previous >> 32 != 0 {
        if let Err(error) = activate(port) {
            unregister(local);
            return Err(error);
        }
    }
    Ok(())
}

#[inline]
fn unregister(local: u32) {
    ACTIVE
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |value| {
            Some(
                ((value >> 32) - 1) << 32
                    | ((value & u64::from(u32::MAX)) ^ u64::from(local)),
            )
        })
        .unwrap();
}

#[inline]
fn active() -> u64 {
    ACTIVE.load(Ordering::SeqCst) >> 32
}

#[inline]
fn sole_port() -> usize {
    let value = ACTIVE.load(Ordering::SeqCst);
    if value >> 32 == 1 {
        (value & u64::from(u32::MAX)).to_usize()
    } else {
        0
    }
}

#[inline]
pub(super) fn stop(local: HANDLE) {
    unregister(local.addr().try_to_u32().unwrap());
    if RUNNING.load(Ordering::SeqCst) {
        unsafe {
            PostQueuedCompletionStatus(
                ptr::without_provenance_mut(PORT.load(Ordering::Acquire)),
                0,
                0,
                ptr::null_mut(),
            )
        };
    }
}

pub(super) struct DirectGuard;

impl Drop for DirectGuard {
    fn drop(&mut self) {
        if DIRECT.fetch_sub(1, Ordering::SeqCst) == 1
            && RUNNING.load(Ordering::SeqCst)
        {
            unsafe { WakeByAddressAll(ptr::from_ref(&DIRECT).cast()) };
        }
    }
}

#[inline]
pub(super) fn direct() -> Option<DirectGuard> {
    if active() != 1 || RUNNING.load(Ordering::SeqCst) {
        return None;
    }
    DIRECT.fetch_add(1, Ordering::SeqCst);
    let guard = DirectGuard;
    if active() == 1 && !RUNNING.load(Ordering::SeqCst) {
        Some(guard)
    } else {
        None
    }
}
