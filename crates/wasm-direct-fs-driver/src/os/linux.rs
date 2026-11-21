//! The external items of Linux that `Fuse` must use.

use core::ffi::{c_char, c_int, c_ulong, c_void};

// 교시: "Windows/Linux 에서의 마운트 빨리 구현해라." and "Linux 에서는 gvfs 를
// 우선 사용하되 없으면 /run (root) 혹은 /run/user/<uid> (user) 등에서 적절한
// 하위 디렉토리 구성을 하여 마운트하라." and "반드시 사용해야만 하는
// OS-의존성 외부 함수들, extern import 등은 모두 그 "반드시" 사용해야 하는
// 근거를, 특히 wasm-direct-core 로는 절대 불가능하거나 비용이 비싼 (성능을
// 해치는) 경우임을 명확히 입증한 다음 src/os/<platform>.rs 에서 근거 주석과
// 함께 정의되어야 한다."
//
// Ground: a drive of FUSE stands only once the kernel attaches the descriptor
// of /dev/fuse the driver opened to a directory, and only mount(2) with
// `fd=<descriptor>` among its options does that. wasm-direct-core offers no
// work that mounts: its builtins are clock, epipe, fs, fs_stream, pipe,
// process, process_pipe, socket, socket_stream, stdio and time, and the names
// mount, umount and fuse answer zero lines in its source. Its process route
// starts mount(8) without the descriptor, since every open of
// wasm-direct-core carries `O_CLOEXEC` (edma/io_uring/fs.rs:103) and the
// clear of that flag takes fcntl(2), one more os item beside one process
// start of about 1.3 ms against the one call of mount(2), and `mount -i -t
// fuse -o fd=3,rootmode=40000,user_id=0,group_id=0` beside a closed
// descriptor 3 answers "wrong fs type, bad option, bad superblock" (status
// 32) on this host; fusermount3 hands the descriptor it opens back
// over a unix socket as SCM_RIGHTS, which no socket work of wasm-direct-core
// receives. The same holds for the unmount at the stop: umount2(2) with
// `MNT_FORCE` and `MNT_DETACH` aborts the session of the drive and detaches
// it, so the pending eDMA read of /dev/fuse answers ENODEV and the driver
// ends by itself; with `MNT_DETACH` alone a drive whose directory a process
// held as its working directory served on until that process ended (the
// SIGTERM of a controller beside `sleep 20` there ended after 18,999 ms).
unsafe extern "C" {
    /// Attaches the file system `fstype` of `source` with the options `data`
    /// to the directory `target`, or answers -1 on a failure (mount(2)).
    pub(crate) unsafe fn mount(
        source: *const c_char,
        target: *const c_char,
        fstype: *const c_char,
        flags: c_ulong,
        data: *const c_void,
    ) -> c_int;

    /// Detaches the file system at the directory `target`, or answers -1 on
    /// a failure (umount2(2)).
    pub(crate) unsafe fn umount2(target: *const c_char, flags: c_int) -> c_int;
}

// 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의 벤치마킹 시
// 각각 H/W 성능과 드라이버 성능을 거의 동일하게 최대한 낼 수 있어야 하며" and
// "반드시 사용해야만 하는 OS-의존성 외부 함수들, extern import 등은 모두 그
// "반드시" 사용해야 하는 근거를, 특히 wasm-direct-core 로는 절대 불가능하거나
// 비용이 비싼 (성능을 해치는) 경우임을 명확히 입증한 다음 src/os/<platform>.rs
// 에서 근거 주석과 함께 정의되어야 한다."
//
// Ground: the eDMA bind of a listening socket of wasm-direct-core sets
// TCP_NODELAY among its options (the setsockopts macro, edma/blocking/
// socket.rs:15-60, applied in edma/io_uring/socket.rs:65), so every socket its
// listen accepts sends each segment as it stands, while its eDMA connect makes
// the socket and connects it with zero options (edma/io_uring/socket.rs:
// 161-192), and its builtins name no option of a connected socket. A link
// whose Write sends a short head ahead of the bytes a splice moves holds the
// last segment of those bytes until the far side acknowledges that head: in
// the Ubuntu x86_64 VM, 1 MiB direct writes with fsync at 73 and 61 MB/s
// against 890 and 904 MB/s (steps 725 and 726, medians of five rounds).
unsafe extern "C" {
    /// Sets the option `name` of the level `level` of the socket `fd` to the
    /// `length` bytes at `value`, or answers -1 on a failure (setsockopt(2)).
    pub(crate) unsafe fn setsockopt(
        fd: c_int,
        level: c_int,
        name: c_int,
        value: *const c_void,
        length: u32,
    ) -> c_int;
}
