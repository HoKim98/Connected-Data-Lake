//! The external items of macOS that `Capacity` and `Volume` must use.

use core::ffi::{c_char, c_int, c_ulong, c_void};

// 교시: "하단 바 (VPN 연결 수, 원격 데스크톱 세션 숫자, 파일시스템 마운트 수
// 등 수량을 아주 간단히 보여주고" and "반드시 사용해야만 하는 OS-의존성 외부
// 함수들, extern import 등은 모두 그 "반드시" 사용해야 하는 근거를, 특히
// wasm-direct-core 로는 절대 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을
// 명확히 입증한 다음 src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야
// 한다."
//
// Ground: macOS keeps the logical cores (`hw.logicalcpu`) and the physical
// memory (`hw.memsize`) of the machine in the kernel alone; no file holds
// either (`/proc` stands absent in Datas-iMac.local). wasm-direct-core offers
// no capacity work: its builtins are clock, epipe, fs, fs_stream, pipe,
// process, process_pipe, socket, socket_stream, stdio and time, and its
// `cpu::CpuSet::current` stands behind its feature `std` and answers the CPUs
// of the calling thread. The fs builtins reach files alone, and the process
// builtins reach the values through a start of `sysctl` alone: in
// Datas-iMac.local `sysctl -n hw.logicalcpu hw.memsize` takes 5.01 ms, the
// 4.94 ms of an empty process start (`true`) with the call itself beside it,
// 20 runs each.
unsafe extern "C" {
    /// Reads the value of the kernel state `name` into `old` of `*size`
    /// bytes and sets nothing when `new` is null (sysctlbyname(3)).
    pub(crate) unsafe fn sysctlbyname(
        name: *const c_char,
        old: *mut c_void,
        size: *mut usize,
        new: *const c_void,
        new_size: usize,
    ) -> i32;
}

// 교시: "남은일같은소리하네복구다끝냈냐고" and "반드시 사용해야만 하는
// OS-의존성 외부 함수들, extern import 등은 모두 그 "반드시" 사용해야 하는
// 근거를, 특히 wasm-direct-core 로는 절대 불가능하거나 비용이 비싼 (성능을
// 해치는) 경우임을 명확히 입증한 다음 src/os/<platform>.rs 에서 근거 주석과
// 함께 정의되어야 한다."
//
// Ground: the ticks of the cores in each state stand in the kernel alone;
// sysctlbyname reaches no counter of them on macOS (`sysctl kern.cp_time`
// answers unknown oid in Datas-iMac.local), no file holds them (`/proc`
// stands absent), and wasm-direct-core offers no time work of the cores (its
// builtins listed above). The process builtins reach them through a start of
// `top -l 1` alone, 1.36 s for one sample in Datas-iMac.local, while the
// percent the console reads needs two samples of one short interval.
unsafe extern "C" {
    /// The task port of this task, which mach_task_self of mach/mach_init.h
    /// names.
    pub(crate) static mach_task_self_: u32;

    /// Answers a send right of the host port of this task (mach_host_self of
    /// mach/mach_init.h).
    pub(crate) unsafe fn mach_host_self() -> u32;

    /// Fills `info` of `*count` integers with the statistics `flavor` of the
    /// host `host` and answers zero, else a fault (host_statistics of
    /// mach/host_info.h).
    pub(crate) unsafe fn host_statistics(
        host: u32,
        flavor: c_int,
        info: *mut u32,
        count: *mut u32,
    ) -> c_int;

    /// Releases one user reference of the right `name` of the task `task`
    /// (mach_port_deallocate of mach/mach_port.h).
    pub(crate) unsafe fn mach_port_deallocate(task: u32, name: u32) -> c_int;
}

// 교시: "남은일같은소리하네복구다끝냈냐고" and "반드시 사용해야만 하는
// OS-의존성 외부 함수들, extern import 등은 모두 그 "반드시" 사용해야 하는
// 근거를, 특히 wasm-direct-core 로는 절대 불가능하거나 비용이 비싼 (성능을
// 해치는) 경우임을 명확히 입증한 다음 src/os/<platform>.rs 에서 근거 주석과
// 함께 정의되어야 한다."
//
// Ground: the bytes each network interface received and transmitted stand
// in the kernel alone; no file holds them (`/proc` stands absent), and
// wasm-direct-core offers no network interface work (its builtins listed
// above; `socket` opens sockets alone). The process builtins reach them
// through a start of `netstat -ib` alone, a start for each of the two samples
// of one short interval the rate the console reads needs.
unsafe extern "C" {
    /// Answers in `*list` the list of the addresses of the interfaces the
    /// call allocates, each `ifaddrs` with the `if_data` of the link of its
    /// interface at `ifa_data` for an `AF_LINK` address, and answers zero,
    /// else -1 (getifaddrs(3)).
    pub(crate) unsafe fn getifaddrs(list: *mut *mut c_void) -> c_int;

    /// Frees a list getifaddrs allocated (getifaddrs(3)).
    pub(crate) unsafe fn freeifaddrs(list: *mut c_void);
}

// 교시: "내 Windows PC 에서 브라우저로 console 에 접속하면 로컬/원격의 모든
// 등록된 디스크를 드라이브 문자 형태로 마운트할 수 있어야 한다." and "반드시
// 사용해야만 하는 OS-의존성 외부 함수들, extern import 등은 모두 그 "반드시"
// 사용해야 하는 근거를, 특히 wasm-direct-core 로는 절대 불가능하거나 비용이
// 비싼 (성능을 해치는) 경우임을 명확히 입증한 다음 src/os/<platform>.rs 에서
// 근거 주석과 함께 정의되어야 한다."
//
// Ground: macOS keeps its mounted file systems, their flags and their space
// in the kernel alone; no file lists them (`/proc` stands absent and the
// mount table lives in the kernel). wasm-direct-core offers no file system
// space work: its builtins are clock, epipe, fs, fs_stream, pipe, process,
// process_pipe, socket, socket_stream, stdio and time, and the statx
// metadata of its `fs::File` answers the size of one file. The process
// builtins reach them through a start of `df` alone: in Datas-iMac.local
// `df -k` takes 5.81 ms against the 4.29 ms of an empty process start
// (`true`), 20 runs each, and a telemetry read takes it at each request.
// x86_64 names the form of 64-bit inodes `getfsstat$INODE64`; aarch64 holds
// that form alone under `getfsstat`.
cfg_select! {
    target_arch = "x86_64" => {
        unsafe extern "C" {
            /// Fills `buffer` of `size` bytes with one `struct statfs` of
            /// 2,168 bytes per mounted file system, or answers their count
            /// for a null `buffer` (getfsstat(2)).
            #[link_name = "getfsstat$INODE64"]
            pub(crate) unsafe fn getfsstat(
                buffer: *mut c_void,
                size: c_int,
                mode: c_int,
            ) -> c_int;
        }
    }
    _ => {
        unsafe extern "C" {
            /// Fills `buffer` of `size` bytes with one `struct statfs` of
            /// 2,168 bytes per mounted file system, or answers their count
            /// for a null `buffer` (getfsstat(2)).
            pub(crate) unsafe fn getfsstat(
                buffer: *mut c_void,
                size: c_int,
                mode: c_int,
            ) -> c_int;
        }
    }
}

// 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라. 고유 UUID 를 지원하는
// 경우 그 값을 그대로 사용하고, 그렇지 않다면 식별가능하고 불변하며 고유한
// 물리적 값들을 활용해 재현가능한 UUID 를 사용하라." and "반드시 사용해야만
// 하는 OS-의존성 외부 함수들, extern import 등은 모두 그 "반드시" 사용해야
// 하는 근거를, 특히 wasm-direct-core 로는 절대 불가능하거나 비용이 비싼
// (성능을 해치는) 경우임을 명확히 입증한 다음 src/os/<platform>.rs 에서 근거
// 주석과 함께 정의되어야 한다."
//
// Ground: macOS keeps the UUID of each volume in its file system and hands it
// out through the attributes of the volume alone; no file holds it
// (`/dev/disk/by-uuid` and `/proc` stand absent in Datas-iMac.local).
// wasm-direct-core offers no volume attribute work: its builtins are clock,
// epipe, fs, fs_stream, pipe, process, process_pipe, socket, socket_stream,
// stdio and time, and the statx metadata of its `fs::File` answers mode,
// time and size. The process builtins reach the UUID through a start of
// `diskutil info` alone: in Datas-iMac.local `diskutil info /` takes 111 to
// 164 ms for each start, five starts in one ssh beside five `true` starts,
// two rounds.
unsafe extern "C" {
    /// Fills `reply` of `size` bytes with the attributes of the file system
    /// object at `path` that `list`, a `struct attrlist`, asks for
    /// (getattrlist(2)).
    pub(crate) unsafe fn getattrlist(
        path: *const c_char,
        list: *mut [u32; 6],
        reply: *mut c_void,
        size: usize,
        options: u32,
    ) -> c_int;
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
// socket_stream, stdio and time, and getfsstat(2) answers the table at once,
// changed or not, so its one route reads the table on a period, a wake with
// no event against "아무 요청이 없는 상태에서는 프로세서 사용량이 0에
// 가까워야 한다" and a delay of one period on each change. macOS posts the
// notices `com.apple.system.kernel.mount` and
// `com.apple.system.kernel.unmount` of notify(3): the run A14 636 in
// Datas-iMac.local shows each, `notifyutil -1` of the one answering at the
// attach of a disk image and of the other at its detach.
// notify_register_file_descriptor(3) writes the token of each notice to a
// descriptor, a pipe in the blocking mode: the run 642b in Datas-iMac.local
// shows the runtime thread of the kqueue kind held in read(2) on it (/v1/info
// 000 at its 5 s limit before a mount, 200 in 0.019 s right after it, 000
// again once its notices stand read), and `builtins::fs::device_control` of
// wasm-direct-core answers `Unsupported` in the kqueue kind, so the `FIONBIO`
// request of ioctl(2) makes its reads answer `EAGAIN`, and the eDMA read of
// wasm-direct-core waits in the kqueue kind for the next notice.
unsafe extern "C" {
    /// Runs the control `request` of the descriptor `fd` on the structure
    /// its one variadic argument points to, or answers -1 on a failure
    /// (ioctl(2)).
    pub(crate) unsafe fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;

    /// Registers the notice `name` on a descriptor, a new one written into
    /// `fd` or, under `NOTIFY_REUSE` in `flags`, the one `fd` names, writes
    /// the token of the registration into `token`, and answers zero
    /// (`NOTIFY_STATUS_OK`) or the status of a failure (notify(3)).
    pub(crate) unsafe fn notify_register_file_descriptor(
        name: *const c_char,
        fd: *mut c_int,
        flags: c_int,
        token: *mut c_int,
    ) -> u32;
}
