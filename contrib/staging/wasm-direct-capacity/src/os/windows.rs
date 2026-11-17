//! The external items of Windows that `Capacity` and `Volume` must use.

use core::ffi::c_char;

// 교시: "하단 바 (VPN 연결 수, 원격 데스크톱 세션 숫자, 파일시스템 마운트 수
// 등 수량을 아주 간단히 보여주고" and "반드시 사용해야만 하는 OS-의존성 외부
// 함수들, extern import 등은 모두 그 "반드시" 사용해야 하는 근거를, 특히
// wasm-direct-core 로는 절대 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을
// 명확히 입증한 다음 src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야
// 한다."
//
// Ground: Windows keeps the logical cores of every processor group and the
// physical memory of the machine in the kernel alone; no file and no
// registry value holds them. wasm-direct-core offers no capacity work: its
// builtins are clock, epipe, fs, fs_stream, pipe, process, process_pipe,
// socket, socket_stream, stdio and time, and its `cpu::CpuSet::current`
// stands behind its feature `std` and answers the CPUs of the calling thread
// in its group. The process builtins reach the memory through a start of
// `systeminfo` alone (`WMIC.exe` stands absent in DataPond-VM): 3,552 ms for
// each start in DataPond-VM, five starts in one ssh beside five cmd builtins,
// and it answers the memory rounded to MB ("8,154 MB"). The environment value
// NUMBER_OF_PROCESSORS, which Clap reads, comes from the parent process,
// which sets it freely.
#[link(name = "kernel32")]
unsafe extern "system" {
    /// Answers the logical cores of the processor group `group`, of every
    /// group for `ALL_PROCESSOR_GROUPS`, or zero on a failure
    /// (GetActiveProcessorCount of winbase.h).
    pub(crate) unsafe fn GetActiveProcessorCount(group: u16) -> u32;

    /// Fills `status`, a `MEMORYSTATUSEX` of 64 bytes whose first field holds
    /// its size, with the memory of the machine, or answers zero on a
    /// failure (GlobalMemoryStatusEx of sysinfoapi.h).
    pub(crate) unsafe fn GlobalMemoryStatusEx(status: *mut [u64; 8]) -> i32;
}

// 교시: "내 Windows PC 에서 브라우저로 console 에 접속하면 로컬/원격의 모든
// 등록된 디스크를 드라이브 문자 형태로 마운트할 수 있어야 한다." and "반드시
// 사용해야만 하는 OS-의존성 외부 함수들, extern import 등은 모두 그 "반드시"
// 사용해야 하는 근거를, 특히 wasm-direct-core 로는 절대 불가능하거나 비용이
// 비싼 (성능을 해치는) 경우임을 명확히 입증한 다음 src/os/<platform>.rs 에서
// 근거 주석과 함께 정의되어야 한다."
//
// Ground: Windows keeps its drives, their kinds and their space in the kernel
// alone; no file and no registry value holds the free bytes of a drive.
// wasm-direct-core offers no drive or space work: its builtins are clock,
// epipe, fs, fs_stream, pipe, process, process_pipe, socket, socket_stream,
// stdio and time, and the metadata of its `fs::File` answers the size of one
// file. The process builtins reach them through a start of `fsutil` alone:
// `fsutil volume diskfree C:` takes 23 ms for each start in DataPond-VM,
// five starts in one ssh beside five cmd builtins, one drive per start, and a
// telemetry read takes it at each request.
#[link(name = "kernel32")]
unsafe extern "system" {
    /// Fills the three counts with the bytes of the volume that holds the
    /// directory `root` free for the caller, its bytes and its free bytes,
    /// or answers zero on a failure (GetDiskFreeSpaceExA of fileapi.h).
    pub(crate) unsafe fn GetDiskFreeSpaceExA(
        root: *const c_char,
        available: *mut u64,
        total: *mut u64,
        free: *mut u64,
    ) -> i32;

    /// Answers the kind of the drive of the root directory `root`, such as
    /// `DRIVE_FIXED` (GetDriveTypeA of fileapi.h).
    pub(crate) unsafe fn GetDriveTypeA(root: *const c_char) -> u32;

    /// Answers the drives of the machine, one bit each from `A:` at bit 0,
    /// or zero on a failure (GetLogicalDrives of fileapi.h).
    pub(crate) unsafe fn GetLogicalDrives() -> u32;
}
