//! The external items of Linux that `Volume` must use.

use core::ffi::{c_char, c_void};

// 교시: "내 Windows PC 에서 브라우저로 console 에 접속하면 로컬/원격의 모든
// 등록된 디스크를 드라이브 문자 형태로 마운트할 수 있어야 한다." and "반드시
// 사용해야만 하는 OS-의존성 외부 함수들, extern import 등은 모두 그 "반드시"
// 사용해야 하는 근거를, 특히 wasm-direct-core 로는 절대 불가능하거나 비용이
// 비싼 (성능을 해치는) 경우임을 명확히 입증한 다음 src/os/<platform>.rs 에서
// 근거 주석과 함께 정의되어야 한다."
//
// Ground: Linux keeps the space of a mounted file system in its super block
// alone; `/proc/self/mounts`, which the eDMA reads of wasm-direct-core reach,
// names each mount without its space, and no procfs or sysfs file holds the
// free bytes. wasm-direct-core offers no file system space work: its builtins
// are clock, epipe, fs, fs_stream, pipe, process, process_pipe, socket,
// socket_stream, stdio and time, and the statx metadata of its `fs::File`
// answers the size of one file. The process builtins reach the space through
// a start of `df` alone: on this host `df -B1` takes 2,162 us against the
// 615 us of an empty process start (`true`), 20 runs each, and a telemetry
// read takes it at each request. statfs(2) answers the same space in 9 to
// 22 us a call (strace -T, 20 calls over five telemetry reads of four
// volumes on this host).
unsafe extern "C" {
    /// Fills `status`, a `struct statfs` of 120 bytes, with the space of the
    /// file system that holds `path` (statfs(2)).
    pub(crate) unsafe fn statfs(
        path: *const c_char,
        status: *mut c_void,
    ) -> i32;
}

// 교시: "사용자가 수동으로 새로고침 버튼을 누르는 오만한 UX 가 없어야 한다."
// and "반드시 사용해야만 하는 OS-의존성 외부 함수들, extern import 등은 모두
// 그 "반드시" 사용해야 하는 근거를, 특히 wasm-direct-core 로는 절대
// 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을 명확히 입증한 다음
// src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야 한다."
//
// Ground: the volumes of the machine change at each mount and unmount, and
// every page that shows them takes the change with zero reload.
// wasm-direct-core offers no notice of the mount table: its builtins are
// clock, epipe, fs, fs_stream, pipe, process, process_pipe, socket,
// socket_stream, stdio and time, and an eDMA read of `/proc/self/mounts`
// answers the table at once, changed or not, so its one route reads the
// table on a period, a wake with no event against "아무 요청이 없는
// 상태에서는 프로세서 사용량이 0에 가까워야 한다" and a delay of one period
// on each change. The run A14 630 shows the need: a loop mount on
// data-pond-ubuntu reached no card of the console page in 90 s, and its
// unmount none in 90 s. fanotify(7) of Linux 6.14 and later hands a
// descriptor that turns readable at each mount and unmount of a mount
// namespace (FAN_REPORT_MNT with FAN_MARK_MNTNS), and the eDMA read of
// wasm-direct-core waits on that descriptor until a notice comes.
unsafe extern "C" {
    /// Makes a notification group of the flags `flags` whose notices open
    /// their files under `event_f_flags`, or answers -1 on a failure
    /// (fanotify_init(2)).
    pub(crate) unsafe fn fanotify_init(flags: u32, event_f_flags: u32) -> i32;

    /// Adds to or removes from the group `fd`, under `flags`, the notices of
    /// `mask` on the object at `pathname` under `dirfd`, or answers -1 on a
    /// failure (fanotify_mark(2)).
    pub(crate) unsafe fn fanotify_mark(
        fd: i32,
        flags: u32,
        mask: u64,
        dirfd: i32,
        pathname: *const c_char,
    ) -> i32;
}
