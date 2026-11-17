//! The external items of Windows that `Controller` must use.

use core::ffi::c_void;

// 교시: "당연히 브라우저에서 '마운트'를 누르고 읽기/쓰기가 잘 작동되는지
// 검증해야 하며" and "반드시 사용해야만 하는 OS-의존성 외부 함수들, extern
// import 등은 모두 그 "반드시" 사용해야 하는 근거를, 특히 wasm-direct-core
// 로는 절대 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을 명확히 입증한
// 다음 src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야 한다."
//
// Ground: a mount writes a shorter file in place, as an editor saves one, so
// the `RESIZE` command sets the size of a file. wasm-direct-core offers no
// work that sets the size of a file: its builtins are clock, epipe, fs,
// fs_stream, pipe, process, process_pipe, socket, socket_stream, stdio and
// time, and its `FileOptions::truncate` opens a file at zero bytes alone. Its
// process route starts `fsutil file seteof` for each resize: 21,988 us a
// resize from 4 KiB to 2 KiB and back in DataPond-VM beyond the cmd builtins
// of the same loop, 20 starts in one ssh. Its file route reads the kept head
// into memory, opens the file at zero bytes and writes the head back, the
// whole kept head through memory for each resize. The `controller` case, its
// 16 commands with three calls of SetFileInformationByHandle among them,
// finishes in 10 to 30 ms in DataPond-VM, three runs.
#[link(name = "kernel32")]
unsafe extern "system" {
    /// Sets the information of the class `class` of the file of `handle`
    /// from the `bytes` at `information`, or answers zero on a failure
    /// (SetFileInformationByHandle of fileapi.h).
    pub(crate) unsafe fn SetFileInformationByHandle(
        handle: *mut c_void,
        class: i32,
        information: *const c_void,
        bytes: u32,
    ) -> i32;
}
