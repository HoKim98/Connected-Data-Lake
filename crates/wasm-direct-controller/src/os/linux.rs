//! The external items of Linux that the controller must use.

#[cfg(feature = "desktop")]
use core::ffi::c_void;

// libvpx's optional active-map encoder is loaded at runtime so installations
// without that native ABI keep their existing GStreamer encoders.
#[cfg(all(feature = "desktop", target_arch = "aarch64"))]
unsafe extern "C" {
    pub(crate) unsafe fn dlopen(
        name: *const core::ffi::c_char,
        flags: i32,
    ) -> *mut c_void;
    pub(crate) unsafe fn dlsym(
        handle: *mut c_void,
        name: *const core::ffi::c_char,
    ) -> *mut c_void;
    pub(crate) unsafe fn dlclose(handle: *mut c_void) -> i32;
}

// 교시: "버전은 get.mobilex.kr 에서 공표하며, 컨트롤러는 30분 단위 주기로
// 버전을 확인해 무중단 롤아웃을 한다." and "반드시 사용해야만 하는 OS-의존성
// 외부 함수들, extern import 등은 모두 그 "반드시" 사용해야 하는 근거를, 특히
// wasm-direct-core 로는 절대 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을
// 명확히 입증한 다음 src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야
// 한다."
//
// Ground: the update owner writes the release that follows into a file of the
// temporary directory, and the controller starts that file, so the file needs
// the right to run. wasm-direct-core creates each file with its `FILE_MODE`
// of 0640 (consts.rs, the opens of edma/io_uring/fs.rs and
// edma/blocking/fs.rs) and offers no work that sets rights: its
// `builtins::fs` holds device_control, flock, fsync, mkdir, open_file,
// open_file_with_statx, read_link, rmdir, rename, statx and unlink, and
// `FileOptions` names no mode. A file of mode 0640 answers EACCES to its
// start: a copy of /bin/true under 0640 exits 126 with "permission denied"
// on this host, and 0 under 0755. Its process route starts chmod(1) for the
// file: 1,293 us a start on this host against 1,284 us of an empty start,
// 20 starts each, while fchmod(2) of the descriptor the owner holds answers
// in 17 to 31 us a call (strace -T, 20 calls; the ground of the os items of
// crates/wasm-direct-fs-websocket on this host), and it sets the rights on
// the very file the owner wrote.
#[cfg(feature = "update")]
unsafe extern "C" {
    /// Sets the rights of the file of the descriptor `fd` to the rights of
    /// `mode`, or answers -1 on a failure (fchmod(2)).
    pub(crate) unsafe fn fchmod(fd: i32, mode: u32) -> i32;
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다." and "반드시 사용해야만 하는 OS-의존성 외부 함수들,
// extern import 등은 모두 그 "반드시" 사용해야 하는 근거를 ... 명확히 입증한
// 다음 src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야 한다."
//
// Ground: a live drive passes to the release that follows with its mount
// kept, so that release needs the very /dev/fuse descriptor of the drive (a
// new open of /dev/fuse names a new session, which no mount holds).
// wasm-direct-core opens every file with `O_CLOEXEC` (edma/io_uring/fs.rs:103)
// and every socket with `SOCK_CLOEXEC`, its `builtins` hold no work that
// clears the flag or hands a descriptor to another process, and
// `builtins::process::spawn` starts the release through std `Command`
// (edma/blocking/process.rs:195-209), which hands a child every descriptor
// without `FD_CLOEXEC`. The mount case
// `a_drive_device_reaches_the_release_that_follows` shows a child of
// `builtins::process::spawn` without the descriptor of an eDMA open, and
// holding it once fcntl(2) cleared its flags: `test -e /proc/self/fd/<fd>`
// in that child exits 1 before and 0 after, on this host.
#[cfg(all(feature = "mount", feature = "update"))]
unsafe extern "C" {
    /// Runs the command `cmd` with the argument `arg` on the descriptor
    /// `fd`, or answers -1 on a failure (fcntl(2)).
    pub(crate) unsafe fn fcntl(fd: i32, cmd: i32, arg: i32) -> i32;
}

// 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시 홀펀칭해 고성능 VPN
// 을 뚫어 사용하라고 했다." and "반드시 사용해야만 하는 OS-의존성 외부
// 함수들, extern import 등은 모두 그 "반드시" 사용해야 하는 근거를, 특히
// wasm-direct-core 로는 절대 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을
// 명확히 입증한 다음 src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야
// 한다."
//
// Ground: a hole punch sends every datagram of the machine from the one UDP
// port its peers name, so the mappings of both translators form for that
// port (RFC 5128 clause 3.3), and the VPN owner sends each packet to the
// endpoint of its peer from its endpoint bound at that port. wasm-direct-core
// offers no send to an address: its `builtins::socket` holds accept,
// bind_tcp, bind_udp, bind_unix, connect_tcp, connect_udp, connect_unix,
// listen, recv, recv_buf_exact, recv_exact, recv_from, recv_typed, send,
// send_exact, send_typed and shutdown, where `send` writes to the peer of a
// connected socket alone, `recv_from` reads one datagram with its sender,
// `connect_udp` makes a new socket at a port the kernel picks,
// and its UDP bind sets no SO_REUSEPORT (edma/io_uring/socket.rs:86-110), so
// one port holds one socket. The vpn case `packets_through_the_account_network`
// shows `send_exact` on the endpoint of `bind_udp` answering the error of
// `EDESTADDRREQ` (`ErrorKind::Other`), and the packet of the interface
// reaching the endpoint of its peer through sendto(2) from the bound port,
// on this host. `MSG_DONTWAIT` keeps the runtime thread free: a socket
// without room answers `EAGAIN` at once and the packet drops, as a full ring
// of a network controller drops a frame.
#[cfg(feature = "vpn")]
unsafe extern "C" {
    /// Sends `len` bytes at `buf` from the socket `fd` under `flags` to the
    /// socket address of `tolen` bytes at `to`, or answers -1 on a failure
    /// (sendto(2)).
    pub(crate) unsafe fn sendto(
        fd: i32,
        buf: *const u8,
        len: usize,
        flags: i32,
        to: *const u8,
        tolen: u32,
    ) -> isize;
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다." and "반드시 사용해야만 하는 OS-의존성 외부 함수들,
// extern import 등은 모두 그 "반드시" 사용해야 하는 근거를, 특히
// wasm-direct-core 로는 절대 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을
// 명확히 입증한 다음 src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야
// 한다."
//
// Ground: the view of a screen of another machine reaches this controller
// over one TCP connection through the network of the account, and a
// controller of that machine that ends behind that network (the deployment
// of its package ends it) sends no end, so the view stands silent until
// `SILENT` (DataPond-VM at release 517: 90 s with zero pictures at its
// update, then the next view at once). The keepalive of TCP ends such a
// connection at the reset or the silence of its peer within seconds while a
// live peer answers each probe. wasm-direct-core sets REUSEADDR, REUSEPORT,
// the buffers and NODELAY on each socket it makes (edma/blocking/socket.rs
// `setsockopts`) and its `builtins::socket` holds no work that sets another
// option of a socket.
#[cfg(feature = "desktop")]
unsafe extern "C" {
    /// Sets the option `name` of the level `level` of the socket `fd` to the
    /// `length` bytes at `value`, or answers -1 (setsockopt(2)).
    pub(crate) unsafe fn setsockopt(
        fd: i32,
        level: i32,
        name: i32,
        value: *const c_void,
        length: u32,
    ) -> i32;
}

// 교시: "결함은 늘 우리 코드 탓"
//
// Ground: the watch of the controller ends a controller whose local HTTP
// owner or relay sessions stand answering nothing, and its unit starts it
// again on a failure alone (`Restart=on-failure`). The watch handed the end
// to the root owner, whose end marked the stop of the watch, so the watch
// let go once the end of the owners stood (data-pond-ubuntu arm64 643: the
// watch ended the controller at 2026-12-11 10:56:45 KST, the relay owner
// then stood past its stop, and the process stood without its key in the
// relay); its `panic!` unwinds in the release build and ends its thread
// alone. wasm-direct-core offers zero works that end a process; abort(3)
// ends it with SIGABRT, a failure of the unit.
#[cfg(feature = "http")]
unsafe extern "C" {
    /// Ends the process at once with SIGABRT (abort(3)).
    pub(crate) unsafe fn abort() -> !;
}
