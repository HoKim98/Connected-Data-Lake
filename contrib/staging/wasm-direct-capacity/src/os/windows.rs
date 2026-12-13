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
// which sets it freely. The whole telemetry read in process, these two calls
// with the drive calls below, answers in 1.56 to 12.84 ms (five reads in
// DataPond-VM, three under 2 ms).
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

// 교시: "남은일같은소리하네복구다끝냈냐고" and "반드시 사용해야만 하는
// OS-의존성 외부 함수들, extern import 등은 모두 그 "반드시" 사용해야 하는
// 근거를, 특히 wasm-direct-core 로는 절대 불가능하거나 비용이 비싼 (성능을
// 해치는) 경우임을 명확히 입증한 다음 src/os/<platform>.rs 에서 근거 주석과
// 함께 정의되어야 한다."
//
// Ground: the idle, kernel and user time of every core stands in the kernel
// alone, like the capacity above; no file and no registry value holds it, and
// wasm-direct-core offers no time work of the cores (its builtins listed
// above; `clock` answers wall and monotonic clocks alone). The process
// builtins reach it through a start of `typeperf` or `wmic` alone, a start of
// seconds for each sample (the 3,552 ms of `systeminfo` above), while the
// percent the console reads needs two samples of one short interval.
#[link(name = "kernel32")]
unsafe extern "system" {
    /// Fills `idle`, `kernel` and `user`, each a `FILETIME` in 100 ns units,
    /// with the idle, kernel and user time of every core since the start, the
    /// kernel time holding the idle time, or answers zero on a failure
    /// (GetSystemTimes of processthreadsapi.h).
    pub(crate) unsafe fn GetSystemTimes(
        idle: *mut u64,
        kernel: *mut u64,
        user: *mut u64,
    ) -> i32;
}

// 교시: "남은일같은소리하네복구다끝냈냐고" and "반드시 사용해야만 하는
// OS-의존성 외부 함수들, extern import 등은 모두 그 "반드시" 사용해야 하는
// 근거를, 특히 wasm-direct-core 로는 절대 불가능하거나 비용이 비싼 (성능을
// 해치는) 경우임을 명확히 입증한 다음 src/os/<platform>.rs 에서 근거 주석과
// 함께 정의되어야 한다."
//
// Ground: the octets each network interface received and transmitted stand
// in the kernel alone; no file and no registry value holds them, and
// wasm-direct-core offers no network interface work (its builtins listed
// above; `socket` opens sockets alone). The process builtins reach them
// through a start of `netstat -e` or `typeperf` alone, a start of seconds
// for each sample (the 3,552 ms of `systeminfo` above), while the rate the
// console reads needs two samples of one short interval.
#[link(name = "iphlpapi")]
unsafe extern "system" {
    /// Answers in `*table` a `MIB_IF_TABLE2` the call allocates, its count
    /// in its first `u32` and its rows of 1,352 bytes from byte 8, and
    /// answers zero, else a fault (GetIfTable2 of netioapi.h).
    pub(crate) unsafe fn GetIfTable2(table: *mut *mut u8) -> u32;

    /// Frees a table GetIfTable2 allocated (FreeMibTable of netioapi.h).
    pub(crate) unsafe fn FreeMibTable(table: *mut u8);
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
// telemetry read takes it at each request. The in-process telemetry read with
// the three calls below answers every drive in 1.56 to 12.84 ms (five reads
// in DataPond-VM, three under 2 ms).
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

    /// Writes the NUL-terminated roots of the machine's drives, followed by
    /// a final NUL. With a short buffer it returns the required size
    /// including the final NUL. With a sufficient buffer it returns the
    /// length excluding the final NUL (GetLogicalDriveStringsA of fileapi.h).
    pub(crate) unsafe fn GetLogicalDriveStringsA(
        size: u32,
        roots: *mut c_char,
    ) -> u32;
}

// 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라. 고유 UUID 를 지원하는
// 경우 그 값을 그대로 사용하고, 그렇지 않다면 식별가능하고 불변하며 고유한
// 물리적 값들을 활용해 재현가능한 UUID 를 사용하라." and "반드시 사용해야만
// 하는 OS-의존성 외부 함수들, extern import 등은 모두 그 "반드시" 사용해야
// 하는 근거를, 특히 wasm-direct-core 로는 절대 불가능하거나 비용이 비싼
// (성능을 해치는) 경우임을 명확히 입증한 다음 src/os/<platform>.rs 에서 근거
// 주석과 함께 정의되어야 한다."
//
// Ground: Windows keeps the GUID of each volume in its mount manager, and the
// drive letter names the volume alone; no file holds the GUID, and the
// registry key MountedDevices keeps it in binary values that only the
// registry calls reach. wasm-direct-core offers no volume or registry work:
// its builtins are clock, epipe, fs, fs_stream, pipe, process, process_pipe,
// socket, socket_stream, stdio and time. The process builtins reach the GUID
// through a start of `mountvol` alone: `mountvol C:\ /L` takes 8.4 to 20.2
// ms for each start in DataPond-VM, five starts in one ssh beside five cmd
// builtins, two rounds, one drive per start.
#[link(name = "kernel32")]
unsafe extern "system" {
    /// Fills `name` of `size` bytes with the volume name
    /// `\\?\Volume{<GUID>}\` of the volume at the directory `point`, or
    /// answers zero on a failure (GetVolumeNameForVolumeMountPointA of
    /// fileapi.h).
    pub(crate) unsafe fn GetVolumeNameForVolumeMountPointA(
        point: *const c_char,
        name: *mut c_char,
        size: u32,
    ) -> i32;
}
