//! The external items of macOS that `Capacity` and `Volume` must use.

use core::ffi::{c_char, c_int, c_void};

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
