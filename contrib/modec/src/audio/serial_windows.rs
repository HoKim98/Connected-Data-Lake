//! Core Windows overlapped read/write ownership applied to exclusive COM
//! handles. Native completion callbacks only deliver the eDMA work's result;
//! the existing service owns scheduling, deadlines and cancellation.

use alloc::{sync::Arc, vec, vec::Vec};
use core::{
    cell::UnsafeCell,
    ffi::c_void,
    ptr,
    sync::atomic::{AtomicPtr, AtomicUsize, Ordering},
};

use anyhow::{Result, ensure};
use wasm_direct_core::{
    error::{Error, ErrorKind},
    fd::OwnedFd,
    futures::channel::oneshot,
    result::Result as IoResult,
};
use windows_sys::Win32::{
    Devices::Communication::{
        COMMTIMEOUTS, DCB, GetCommState, GetCommTimeouts, NOPARITY, ONESTOPBIT,
        PURGE_RXCLEAR, PurgeComm, SetCommState, SetCommTimeouts,
    },
    Foundation::{
        CloseHandle, ERROR_IO_PENDING, GENERIC_READ, GENERIC_WRITE,
        GetLastError, HANDLE, INVALID_HANDLE_VALUE,
    },
    Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, ReadFile, WriteFile,
    },
    System::{
        IO::{CancelIoEx, OVERLAPPED},
        Threading::{
            CancelThreadpoolIo, CloseThreadpoolIo, CreateThreadpoolIo,
            PTP_CALLBACK_INSTANCE, PTP_IO, StartThreadpoolIo,
        },
    },
};

use crate::sync::Lock;

use super::{Binding, Port};

mod wake;

// process::windows::Handle ownership, including cancellation while creating
// the eDMA completion sockets before a Device has been published.
struct Handle(Option<HANDLE>);

impl Drop for Handle {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            unsafe { CloseHandle(handle) };
        }
    }
}

struct Device {
    handle: AtomicPtr<c_void>,
    io: PTP_IO,
    pending: AtomicUsize,
    drained: Arc<wake::Notify>,
}

// The handle is immutable until all submitted operations complete. The OS
// owns completion callbacks; pending/drained carry their only shared state.
unsafe impl Send for Device {}
unsafe impl Sync for Device {}

impl Device {
    fn close(&self) -> IoResult<()> {
        let handle = self.handle.swap(ptr::null_mut(), Ordering::AcqRel);
        if !handle.is_null() && unsafe { CloseHandle(handle) } == 0 {
            return Err(last_error());
        }
        Ok(())
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        if let Err(error) = self.close() {
            ::wasm_direct_core::tracing::warn!(
                "failed to close a serial device: {error}"
            );
        }
        // Every outstanding completion owns a Device reference. No operation
        // can still be submitted; Windows releases the final callback itself.
        unsafe { CloseThreadpoolIo(self.io) };
    }
}

struct Completion {
    bytes: Vec<u8>,
    count: usize,
    error: u32,
}

#[repr(C)]
struct Entry {
    overlapped: UnsafeCell<OVERLAPPED>,
    bytes: UnsafeCell<Vec<u8>>,
    reply: UnsafeCell<Option<oneshot::Sender<Completion>>>,
    device: Arc<Device>,
    notify: Arc<wake::Notify>,
}

// The buffer is private to one submitted operation. Only its sole completion
// callback reads or moves it after the kernel finishes using it. The waiter
// receives ownership through the existing oneshot channel, never a raw slice.
unsafe impl Send for Entry {}
unsafe impl Sync for Entry {}

impl Entry {
    unsafe fn complete(&self, error: u32, count: usize) {
        let bytes = unsafe { core::mem::take(&mut *self.bytes.get()) };
        let reply = unsafe { (*self.reply.get()).take().unwrap() };
        if reply
            .send(Completion {
                bytes,
                count,
                error,
            })
            .is_err()
        {
            ::wasm_direct_core::tracing::warn!(
                "failed to hand a serial completion to its waiter"
            );
        }
        self.device.pending.fetch_sub(1, Ordering::AcqRel);
        self.device.drained.wake(false);
        self.notify.wake(false);
    }
}

unsafe extern "system" fn complete(
    _: PTP_CALLBACK_INSTANCE,
    _: *mut c_void,
    overlapped: *mut c_void,
    error: u32,
    count: usize,
    _: PTP_IO,
) {
    // repr(C) places OVERLAPPED first. Submission retains one Arc for exactly
    // this callback, including when the awaiting work was cancelled earlier.
    let entry = unsafe { Arc::from_raw(overlapped.cast::<Entry>()) };
    unsafe { entry.complete(error, count) };
}

struct Pending(Arc<Entry>);

impl Drop for Pending {
    fn drop(&mut self) {
        // Cancellation does not release kernel-owned memory. The callback
        // retains the Entry, its buffer and the exclusive device until done.
        unsafe {
            CancelIoEx(
                self.0.device.handle.load(Ordering::Acquire),
                self.0.overlapped.get(),
            )
        };
    }
}

struct Wake {
    notify: Arc<wake::Notify>,
    receiver: OwnedFd,
}

impl Wake {
    async fn new() -> IoResult<Self> {
        let (notify, receiver) = wake::pair().await?;
        Ok(Self { notify, receiver })
    }
}

pub struct Serial {
    device: Arc<Device>,
    read: Lock<Wake>,
    write: Lock<Wake>,
    drained: Wake,
}

impl Serial {
    pub async fn open(binding: &Binding) -> Result<Self> {
        // Validate
        binding.validate()?;
        Self::open_device(&binding.port, binding.baud).await
    }

    pub async fn open_device(path: &str, baud: u32) -> Result<Self> {
        // Validate before opening a device or changing its configuration.
        ensure!(
            super::windows_port(path) && baud > 0,
            "Native COM device and baud rate required"
        );
        let name = path.strip_prefix(r"\\.\").unwrap_or(path);
        let path: Vec<u16> =
            alloc::format!(r"\\.\{}", name.to_ascii_uppercase())
                .encode_utf16()
                .chain(Some(0))
                .collect();
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(last_error().into());
        }
        // serialport::COMPort::open: exclusive 8N1, raw, no flow control.
        let result = unsafe { configure(handle, baud) };
        if let Err(error) = result {
            unsafe { CloseHandle(handle) };
            return Err(error.into());
        }
        Self::attach(handle).await.map_err(Into::into)
    }

    // Only already-owned overlapped handles enter this function. Unlike the
    // core general-file open, COM requires share mode zero. This native
    // completion binding leaves the core's queues and engine defaults intact.
    async fn attach(handle: HANDLE) -> IoResult<Self> {
        let mut handle = Handle(Some(handle));
        // Same native callback boundary as desktop::native_video::wake. Keep
        // one eDMA receiver for each direction and for close, not per packet.
        let read = Wake::new().await?;
        let write = Wake::new().await?;
        let drained = Wake::new().await?;
        let io = unsafe {
            CreateThreadpoolIo(
                handle.0.unwrap(),
                Some(complete),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if io == 0 {
            return Err(last_error());
        }
        Ok(Self {
            device: Arc::new(Device {
                handle: AtomicPtr::new(handle.0.take().unwrap()),
                io,
                pending: AtomicUsize::new(0),
                drained: drained.notify.clone(),
            }),
            read: Lock::new(read),
            write: Lock::new(write),
            drained,
        })
    }

    async fn wait(&self) -> IoResult<()> {
        wake::receive(&self.drained.receiver, &self.drained.notify, || {
            Ok(
                (self.device.pending.load(Ordering::Acquire) == 0)
                    .then_some(()),
            )
        })
        .await
    }

    async fn transfer(
        &self,
        bytes: Vec<u8>,
        read: bool,
    ) -> IoResult<Completion> {
        let count =
            u32::try_from(bytes.len()).map_err(|_| ErrorKind::InvalidInput)?;
        let wake = if read {
            self.read.lock().await
        } else {
            self.write.lock().await
        };
        let (reply, mut receive) = oneshot::channel();
        let entry = Arc::new(Entry {
            overlapped: UnsafeCell::new(unsafe { core::mem::zeroed() }),
            bytes: UnsafeCell::new(bytes),
            reply: UnsafeCell::new(Some(reply)),
            device: self.device.clone(),
            notify: wake.notify.clone(),
        });
        let buffer = unsafe { (*entry.bytes.get()).as_mut_ptr() };
        let handle = self.device.handle.load(Ordering::Acquire);
        let callback = Arc::into_raw(entry.clone());
        self.device.pending.fetch_add(1, Ordering::AcqRel);
        // Core windows::iocp::Entry::submit: ReadFile/WriteFile with a stable
        // OVERLAPPED, accepting ERROR_IO_PENDING as a submitted operation.
        unsafe { StartThreadpoolIo(self.device.io) };
        let success = unsafe {
            if read {
                ReadFile(
                    handle,
                    buffer,
                    count,
                    ptr::null_mut(),
                    entry.overlapped.get(),
                )
            } else {
                WriteFile(
                    handle,
                    buffer,
                    count,
                    ptr::null_mut(),
                    entry.overlapped.get(),
                )
            }
        };
        if success == 0 {
            let error = unsafe { GetLastError() };
            if error != ERROR_IO_PENDING {
                unsafe {
                    CancelThreadpoolIo(self.device.io);
                    let callback = Arc::from_raw(callback);
                    callback.complete(error, 0);
                }
            }
        }
        let _pending = Pending(entry);
        let completion = wake::receive(&wake.receiver, &wake.notify, || {
            receive
                .try_recv()
                .map_err(|_| ErrorKind::Interrupted.into())
        })
        .await?;
        if completion.error != 0 {
            return Err(from_error(completion.error));
        }
        if completion.count > completion.bytes.len() {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(completion)
    }
}

impl Port for Serial {
    async fn read(&self, bytes: &mut Vec<u8>, count: u64) -> IoResult<u64> {
        if count == 0 {
            return Ok(0);
        }
        let count =
            u32::try_from(count).map_err(|_| ErrorKind::InvalidInput)? as usize;
        loop {
            let completion = self.transfer(vec![0; count], true).await?;
            // A serial driver's timeout has no EOF semantics. Caller eDMA
            // deadlines cancel this work; disconnected devices return errors.
            if completion.count > 0 {
                bytes.extend_from_slice(&completion.bytes[..completion.count]);
                return Ok(completion.count as u64);
            }
        }
    }

    async fn write(&self, bytes: &[u8]) -> IoResult<()> {
        let mut rest = bytes;
        while !rest.is_empty() {
            let completion = self.transfer(rest.to_vec(), false).await?;
            if completion.count == 0 {
                return Err(ErrorKind::WriteZero.into());
            }
            rest = &rest[completion.count..];
        }
        Ok(())
    }

    async fn clear_input(&self) -> IoResult<()> {
        if unsafe {
            PurgeComm(self.device.handle.load(Ordering::Acquire), PURGE_RXCLEAR)
        } == 0
        {
            return Err(last_error());
        }
        Ok(())
    }

    async fn close(self) -> IoResult<()> {
        unsafe {
            CancelIoEx(self.device.handle.load(Ordering::Acquire), ptr::null())
        };
        self.wait().await?;
        self.device.close()
    }
}

impl Drop for Serial {
    fn drop(&mut self) {
        let handle = self.device.handle.load(Ordering::Acquire);
        if !handle.is_null() {
            unsafe { CancelIoEx(handle, ptr::null()) };
        }
    }
}

unsafe fn configure(handle: HANDLE, baud: u32) -> IoResult<()> {
    let mut settings: DCB = unsafe { core::mem::zeroed() };
    settings.DCBlength = size_of::<DCB>() as u32;
    if unsafe { GetCommState(handle, &mut settings) } == 0 {
        return Err(last_error());
    }
    // Original serialport Windows DCB initialization, 8N1 and
    // FlowControl::None. Keep TXContinueOnXoff and reserved bits, as that
    // implementation does.
    settings._bitfield = (settings._bitfield & !0x7f7f) | 1;
    settings.BaudRate = baud;
    settings.ByteSize = 8;
    settings.Parity = NOPARITY;
    settings.StopBits = ONESTOPBIT;
    settings.XonChar = 17;
    settings.XoffChar = 19;
    settings.ErrorChar = 0;
    settings.EofChar = 26;
    if unsafe { SetCommState(handle, &settings) } == 0 {
        return Err(last_error());
    }
    let mut actual: DCB = unsafe { core::mem::zeroed() };
    actual.DCBlength = size_of::<DCB>() as u32;
    if unsafe { GetCommState(handle, &mut actual) } == 0 {
        return Err(last_error());
    }
    if actual.BaudRate != baud
        || actual.ByteSize != 8
        || actual.Parity != NOPARITY
        || actual.StopBits != ONESTOPBIT
        || actual._bitfield & 0x7f7f != settings._bitfield & 0x7f7f
    {
        return Err(ErrorKind::InvalidData.into());
    }
    // Documented first-byte completion: buffered data completes immediately,
    // otherwise the first byte completes the read. Application deadlines are
    // still the original eDMA timers, not a driver polling interval.
    let timeouts = COMMTIMEOUTS {
        ReadIntervalTimeout: u32::MAX,
        ReadTotalTimeoutMultiplier: u32::MAX,
        ReadTotalTimeoutConstant: u32::MAX - 1,
        WriteTotalTimeoutMultiplier: 0,
        WriteTotalTimeoutConstant: 0,
    };
    if unsafe { SetCommTimeouts(handle, &timeouts) } == 0 {
        return Err(last_error());
    }
    let mut actual: COMMTIMEOUTS = unsafe { core::mem::zeroed() };
    if unsafe { GetCommTimeouts(handle, &mut actual) } == 0 {
        return Err(last_error());
    }
    if actual.ReadIntervalTimeout != timeouts.ReadIntervalTimeout
        || actual.ReadTotalTimeoutMultiplier
            != timeouts.ReadTotalTimeoutMultiplier
        || actual.ReadTotalTimeoutConstant != timeouts.ReadTotalTimeoutConstant
        || actual.WriteTotalTimeoutMultiplier != 0
        || actual.WriteTotalTimeoutConstant != 0
    {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(())
}

// Error kinds follow core::edma::windows::iocp::from_error.
fn from_error(code: u32) -> Error {
    let kind = match code {
        2 | 3 => ErrorKind::NotFound,
        5 => ErrorKind::PermissionDenied,
        6 | 87 => ErrorKind::InvalidInput,
        8 | 14 => ErrorKind::OutOfMemory,
        32 | 33 | 170 => ErrorKind::ResourceBusy,
        38 => ErrorKind::UnexpectedEof,
        50 | 120 => ErrorKind::Unsupported,
        109 | 232 | 233 => ErrorKind::BrokenPipe,
        995 => ErrorKind::Interrupted,
        1460 => ErrorKind::TimedOut,
        _ => ErrorKind::Other,
    };
    kind.into()
}

fn last_error() -> Error {
    from_error(unsafe { GetLastError() })
}
