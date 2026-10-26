//! SCM callbacks submit one owned message to the resident lifecycle queue.
use super::Command;
use core::{mem::ManuallyDrop, ptr};
use wasm_direct_core::{
    fd::{AsRawFd, RawFd},
    pipe::TypedTx,
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_IO_PENDING, ERROR_WRITE_FAULT, GetLastError, HANDLE,
    },
    Storage::FileSystem::WriteFile,
    System::{
        IO::{GetOverlappedResult, OVERLAPPED},
        Pipes::PeekNamedPipe,
        Threading::CreateEventW,
    },
};

pub(super) fn ready(fd: RawFd) -> bool {
    let mut available = 0;
    // SAFETY: the watch retains this pipe while its owner publishes the stop
    // message. This observes queued bytes without starting an overlapped read.
    let read = unsafe {
        PeekNamedPipe(
            fd as u32 as usize as HANDLE,
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            &mut available,
            ptr::null_mut(),
        )
    };
    read == 0 || available != 0
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라 wasm-direct-core
// task spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당 작업담당자 task 를
// 전용으로 만들어 작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야
// 한다."
pub(super) fn request(
    commands: TypedTx<Command, RawFd>,
) -> core::result::Result<(), u32> {
    let value = ManuallyDrop::new(Command::Request(None));
    // SAFETY: this callback owns the event, message and OVERLAPPED until the
    // write completes. Its low event bit keeps the callback's completion out
    // of the runtime IOCP; the resident consumes the message with pipe2.
    unsafe {
        let event = CreateEventW(ptr::null(), 1, 0, ptr::null());
        if event.is_null() {
            return Err(GetLastError());
        }
        let mut operation: OVERLAPPED = core::mem::zeroed();
        operation.hEvent = (event.addr() | 1) as HANDLE;
        let handle = commands.as_raw_fd() as u32 as usize as HANDLE;
        let mut count = 0;
        let wrote = WriteFile(
            handle,
            (&raw const *value).cast(),
            size_of::<Command>() as u32,
            &mut count,
            &mut operation,
        );
        let result = if wrote == 0 && GetLastError() != ERROR_IO_PENDING {
            Err(GetLastError())
        } else if GetOverlappedResult(handle, &operation, &mut count, 1) == 0 {
            Err(GetLastError())
        } else if count != size_of::<Command>() as u32 {
            Err(ERROR_WRITE_FAULT)
        } else {
            Ok(())
        };
        CloseHandle(event);
        result
    }
}
