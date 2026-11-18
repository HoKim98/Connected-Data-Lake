//! The external items of Linux that `Tun` must use.

use core::ffi::{c_int, c_ulong};

// 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시 홀펀칭해 고성능 VPN
// 을 뚫어 사용하라고 했다." and "반드시 사용해야만 하는 OS-의존성 외부
// 함수들, extern import 등은 모두 그 "반드시" 사용해야 하는 근거를, 특히
// wasm-direct-core 로는 절대 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을
// 명확히 입증한 다음 src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야
// 한다."
//
// Ground: a descriptor of /dev/net/tun carries packets only once the kernel
// attaches it to an interface, and only the `TUNSETIFF` request of ioctl(2)
// on that descriptor does that; an interface takes its address, its netmask
// and its `IFF_UP` flag only through the `SIOCSIFADDR`, `SIOCSIFNETMASK`,
// `SIOCGIFFLAGS` and `SIOCSIFFLAGS` requests of ioctl(2) on a socket.
// wasm-direct-core offers no work that names an interface: its builtins are
// clock, epipe, fs, fs_stream, pipe, process, process_pipe, socket,
// socket_stream, stdio and time, and its one control work,
// `builtins::fs::device_control`, runs on the completion port of Windows
// alone; the io_uring kind hands it to the blocking kind, which answers
// `Unsupported`, as the case of `Tun` shows for `TUNSETIFF` on every run.
unsafe extern "C" {
    /// Runs the control `request` of the device or the socket `fd` on the
    /// structure its one variadic argument points to, or answers -1 on a
    /// failure (ioctl(2)).
    pub(crate) unsafe fn ioctl(fd: c_int, request: Request, ...) -> c_int;
}

/// The request of ioctl(2): `int` in the prototype of musl, `unsigned long`
/// in the prototype of glibc.
pub(crate) type Request = cfg_select! {
    target_env = "musl" => c_int,
    _ => c_ulong,
};
