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
