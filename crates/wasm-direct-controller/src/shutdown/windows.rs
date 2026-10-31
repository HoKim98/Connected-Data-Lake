//! Native relay callbacks observe the resident lifecycle queue.
use core::ptr;
use wasm_direct_core::fd::RawFd;
use windows_sys::Win32::{Foundation::HANDLE, System::Pipes::PeekNamedPipe};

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
