//! The external items of macOS that `Tun` must use.

use core::ffi::{c_char, c_int, c_uint, c_ulong, c_void};

// 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시 홀펀칭해 고성능 VPN
// 을 뚫어 사용하라고 했다." and "반드시 사용해야만 하는 OS-의존성 외부
// 함수들, extern import 등은 모두 그 "반드시" 사용해야 하는 근거를, 특히
// wasm-direct-core 로는 절대 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을
// 명확히 입증한 다음 src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야
// 한다."
//
// Ground: a utun interface of macOS stands only while a socket of the
// `PF_SYSTEM` family and the `SYSPROTO_CONTROL` protocol stays connected to
// the kernel control `com.apple.net.utun_control`: socket(2) makes that
// socket, the `CTLIOCGINFO` request of ioctl(2) turns the control name into
// its id, connect(2) at a `struct sockaddr_ctl` of that id makes the
// interface, getsockopt(2) of `UTUN_OPT_IFNAME` names it, the `FIOCLEX`
// request of ioctl(2) closes it at each exec, so a process started beside the
// interface holds none of it, and the `FIONBIO` request of ioctl(2) makes its
// reads answer `EAGAIN`, so each eDMA read
// waits in the kqueue kind; an interface takes its address, its destination
// and its netmask only through the `SIOCAIFADDR` request of ioctl(2) on a
// socket and its `IFF_UP` flag through `SIOCGIFFLAGS` and `SIOCSIFFLAGS`,
// and the kernel routes its network only after a message of a `PF_ROUTE`
// socket, which socket(2) makes; that message names the interface of its
// route only by the index of a `struct sockaddr_dl` (`net/if_dl.h`), since a
// gateway at an address that two interfaces hold resolves to the first of
// them (netstat -rn on Datas-iMac.local names 100.64/10 on utun4 while utun5
// holds the same address and asked for that route last), and
// if_nametoindex(3) turns the name of the interface into that index.
// wasm-direct-core offers no work that names an interface or makes such a
// socket: its builtins are clock, epipe, fs, fs_stream, pipe, process,
// process_pipe, socket, socket_stream, stdio and time; the sockets of
// `builtins::socket` are TCP, UDP and unix sockets at a `SocketAddr` or a
// path; and its one control work, `builtins::fs::device_control`, runs on
// the completion port of Windows alone; the kqueue kind hands it to the
// blocking kind, which answers `Unsupported`, as the case of `Tun` shows for
// `CTLIOCGINFO` on every run.
unsafe extern "C" {
    /// Makes a socket of the family `domain`, the type `kind` and the
    /// `protocol`, or answers -1 on a failure (socket(2)).
    pub(crate) unsafe fn socket(
        domain: c_int,
        kind: c_int,
        protocol: c_int,
    ) -> c_int;

    /// Connects the socket `fd` to the `address` of `length` bytes, or
    /// answers -1 on a failure (connect(2)).
    pub(crate) unsafe fn connect(
        fd: c_int,
        address: *const c_void,
        length: c_uint,
    ) -> c_int;

    /// Reads the option `name` of the `level` of the socket `fd` into
    /// `value`, whose bytes `length` names before and after the call, or
    /// answers -1 on a failure (getsockopt(2)).
    pub(crate) unsafe fn getsockopt(
        fd: c_int,
        level: c_int,
        name: c_int,
        value: *mut c_void,
        length: *mut c_uint,
    ) -> c_int;

    /// Answers the index of the interface whose name `name` holds up to its
    /// closing NUL, or 0 when no interface holds it (if_nametoindex(3)).
    pub(crate) unsafe fn if_nametoindex(name: *const c_char) -> c_uint;

    /// Runs the control `request` of the socket `fd` on the structure its
    /// one variadic argument points to, or answers -1 on a failure
    /// (ioctl(2)).
    pub(crate) unsafe fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
}
