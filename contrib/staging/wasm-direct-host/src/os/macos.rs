//! The external items of macOS that `Host` must use.

use core::ffi::c_char;

// 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라. 고유 UUID 를 지원하는
// 경우 그 값을 그대로 사용하고" and "여기서 key 값은 컨트롤러의 UUID 를
// 사용한다." "해당 UUID 는 당연히 머신별 고유값이어야 한다." and "반드시
// 사용해야만 하는 OS-의존성 외부 함수들, extern import 등은 모두 그 "반드시"
// 사용해야 하는 근거를, 특히 wasm-direct-core 로는 절대 불가능하거나 비용이
// 비싼 (성능을 해치는) 경우임을 명확히 입증한 다음 src/os/<platform>.rs 에서
// 근거 주석과 함께 정의되어야 한다."
//
// Ground: macOS keeps the identity of the machine (the hardware UUID) in the
// kernel and the I/O Registry and its host name in the kernel; no file holds
// either (`/etc/hostname` stands absent in Datas-iMac.local).
// wasm-direct-core offers no host identity work: its builtins are clock,
// epipe, fs, fs_stream, pipe, process, process_pipe, socket, socket_stream,
// stdio and time. The fs builtins reach files alone, and the process
// builtins reach the values through a start of `ioreg` and of `hostname`
// alone: in Datas-iMac.local `ioreg` takes 17.85 ms for the UUID and
// `hostname` 3.99 ms for the host name, the 4.00 ms of an empty process
// start (`true`) with the call itself beside it, 20 runs each.
unsafe extern "C" {
    /// Writes the host name with its NUL into `name` of `size` bytes
    /// (gethostname(3)).
    pub(crate) unsafe fn gethostname(name: *mut c_char, size: usize) -> i32;

    /// Writes the 16 bytes of the hardware UUID into `id`, waiting at most
    /// `wait`, a `struct timespec` of two 64-bit fields (gethostuuid(2)).
    pub(crate) unsafe fn gethostuuid(id: *mut u8, wait: *const [i64; 2])
    -> i32;
}
