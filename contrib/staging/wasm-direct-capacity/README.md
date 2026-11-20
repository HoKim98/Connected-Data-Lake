# wasm-direct-capacity

The capacity of the machine a program runs on, its logical cores, its memory
and the space of its volumes, read from the operating system on
wasm-direct-core eDMA.

This crate is a pull request to the user and to the industries that
wasm-direct-core serves. It offers the numbers every program that sizes its
work to a machine reads first: how many logical cores the machine holds, how
many bytes of physical memory, and which volumes with how many bytes total
and free, written in the form and the style of wasm-direct-core, and it asks
for review toward wasm-direct-core on that ground.

## What it does

Each mod exposes one struct:

| Mod        | Struct     | Role                                                                 |
| ---------- | ---------- | -------------------------------------------------------------------- |
| `capacity` | `Capacity` | The logical cores and the bytes of the memory of the machine          |
| `disk`     | `Disk`     | One empty disk of Linux: the identity of its NVMe namespace, the name of its device, its bytes |
| `volume`   | `Volume`   | One volume: the identity of its file system, the name of its device, its directory, its total and free bytes |

`Capacity::read().await` reads both values at each call:

| Platform | Logical cores                                                    | Memory                                                  |
| -------- | ---------------------------------------------------------------- | ------------------------------------------------------- |
| Linux    | `/sys/devices/system/cpu/online` through one eDMA read           | `MemTotal` of `/proc/meminfo` through one eDMA read     |
| macOS    | `hw.logicalcpu` through sysctlbyname(3)                          | `hw.memsize` through sysctlbyname(3)                    |
| Windows  | every processor group through `GetActiveProcessorCount`          | `ullTotalPhys` through `GlobalMemoryStatusEx`           |

`cores()` answers the logical cores of the whole machine, every online CPU of
every node and group, independent of the affinity of the calling thread;
`memory()` answers the bytes of the physical memory the operating system
manages.

`Volume::list().await` reads every volume with its space at each call:

| Platform | Volumes                                                                  | Space                                      |
| -------- | ------------------------------------------------------------------------ | ------------------------------------------ |
| Linux    | the first mount of each device of `/proc/self/mounts` with a link in `/dev/disk/by-uuid`, read through eDMA | statfs(2) of its mount point               |
| macOS    | the local volumes the system shows, out of getfsstat(2)                  | the `struct statfs` of the same call       |
| Windows  | the drives of fixed disks, out of `GetLogicalDrives` and `GetDriveTypeA` | `GetDiskFreeSpaceExA` of its root directory |

`name()` answers the device of the volume (`nvme0n1p2`, `disk1s1`, `C:`),
`mount_point()` the directory it stands at (`/`, `/Volumes/Data`, `C:\`),
`total()` its bytes and `available()` its bytes free for the program.
`id()` answers the 128 bits of the UUID of the volume, the resource UUID that
names its mounts: on Linux the name of the `/dev/disk/by-uuid` link of its
device, the device itself or the one its `/dev/mapper` link names, read
through the eDMA `listdir` and `read_link` (a shorter serial such as that of
FAT or NTFS in its low bits; a device without such a link, such as the loop
device of a squashfs image, stays out of the list), on macOS the volume UUID
that getattrlist(2) answers, on Windows the GUID of the volume that
`GetVolumeNameForVolumeMountPointA` answers. `uuid()` writes those 128 bits in
the UUID form of RFC 9562 clause 4, 32 lowercase hexadecimal digits in the
groups `8-4-4-4-12`, the name a resource of the volume takes, so every
caller names a volume in one form.

`Disk::list().await` reads every empty disk of a Linux machine at each call,
the disk a DaemonSet hands to NVMe-over-WebSocket: each whole NVMe namespace
of `/sys/class/block` on a controller whose `device/transport` reads `pcie`,
shown with a node of its own (`hidden` other than `1`), with zero partitions,
zero `holders` and zero mounts of its node in `/proc/self/mounts`. `id()`
answers the identity of its namespace: the `uuid` file, the UUID of the
namespace or, without one, its NGUID, and else the `eui` file, its EUI64 in
the low bits; a namespace with neither, as one of a controller whose
identifiers the kernel sets aside (`bogus_nid`, the emulated controller of
QEMU among them), takes its physical values: the `device/serial` of its
controller, six bits a character in the low 120 bits, the form `Host` of
`wasm-direct-host` gives a serial number, and its `nsid` in the 8 high
bits, so it names the same namespace at every start and every namespace of
a controller apart. A namespace of NVMe over Fabrics, which names a disk of
another machine, and every other block device stay out of the list. `name()` answers its device (`nvme2n1`), `bytes()` its
`size` in sectors of 512 bytes, and `uuid()` the same UUID form as
`Volume`. Each sysfs file takes one eDMA read of one page, the most a sysfs
file holds, and each directory one eDMA listing.

The os mod `os` holds the external items of the platform that `Capacity` and
`Volume` must use, each defined with its ground right above it, and nothing
else; `capacity` and `volume` reach the platform through it alone:

| Platform | Item                                                              | Library   | Ground                                                                                          |
| -------- | ----------------------------------------------------------------- | --------- | ----------------------------------------------------------------------------------------------- |
| Linux    | `statfs(2)`                                                       | libc      | no procfs or sysfs file holds the free bytes; `df` 2,162 us against 615 us for an empty start; `statfs` 9-22 us a call |
| macOS    | `sysctlbyname(3)`                                                 | libSystem | no file holds either value; `sysctl` 5.01 ms through the process builtins                       |
| macOS    | `getfsstat(2)`                                                    | libSystem | no file lists the mounts; `df` 5.81 ms against 4.29 ms for an empty start                        |
| macOS    | `getattrlist(2)`                                                  | libSystem | no file holds the volume UUID; `diskutil info` 111-164 ms per start                               |
| Windows  | `GetActiveProcessorCount`, `GlobalMemoryStatusEx`                 | kernel32  | no file or registry value holds them; `systeminfo` 3,552 ms per start, the memory rounded to MB; the whole telemetry read in process 1.56-12.84 ms |
| Windows  | `GetLogicalDrives`, `GetDriveTypeA`, `GetDiskFreeSpaceExA`        | kernel32  | no file or registry value holds the free bytes; `fsutil` 23 ms per start and drive; the whole telemetry read in process 1.56-12.84 ms |
| Windows  | `GetVolumeNameForVolumeMountPointA`                               | kernel32  | no file holds the GUID of a volume and the registry keeps it in binary values; `mountvol` 8.4-20.2 ms per start and drive |

## Why it stands as a crate

wasm-direct-core reaches files, sockets, pipes, processes and clocks through
its eDMA builtins, and its `cpu::CpuSet::current` answers the CPUs of the
calling thread behind its feature `std`. A program without `std` that sizes
itself to the machine needs the machine numbers: a controller reports them to
its console, a scheduler sizes its pools by the cores, a placement weighs
machines by both, and a telemetry or cluster member of any other industry
keys its rows by them. Each of them would otherwise read three platforms its
own way. One crate gives all of them both numbers, read through eDMA where the
operating system keeps them in a file and through one proven system call
where it keeps them in the kernel alone.

## The wasm-direct-core parts it carries out

| wasm-direct-core part                                        | Where                                                   |
| ------------------------------------------------------------ | ------------------------------------------------------- |
| `fs::File::open` with `FileOptions::read_only`               | the sysfs CPU list and the procfs memory file           |
| `builtins::pipe::pread` of a count over `fd::AsRawFd`        | the eDMA read of each kernel file, whose statx size leaves the read to its count |
| `fs::File::close`                                            | the close of each kernel file before the parse          |
| `builtins::fs_stream::listdir` with `futures::TryStreamExt`  | the links of `/dev/disk/by-uuid`, the block devices of `/sys/class/block`, the partitions and `holders` of a disk, each as one streaming work whose entries `.` and `..` the disk listing leaves out |
| `builtins::fs::read_link` with `path::Path::file_name`       | the device each link names, the form of `sys/bus/pci/driver.rs:29-35` |
| `path::PathBuf::try_new`                                     | the sysfs and procfs paths                              |
| `error::Error::InvalidData`, `error::bail!`                  | a value out of form, a system call that answers a failure |
| `RuntimeBuilder::try_default()`, `build_local()`, `block_on` | the mod-local cases on the default eDMA runtime         |

## Principles kept

- One struct per mod; every other item stays private to its mod; the os mod
  holds the external items alone.
- `#![no_std]` with `alloc` and `core` alone.
- The dependencies: wasm-direct-core with the feature `alloc`, and on Linux
  `builtins-fs` and `builtins-pipe`, the two eDMA builtins its reads take.
  Zero other crates.
- Zero `extern` lines outside `src/os`; each item there carries its ground:
  the order it serves, the work of wasm-direct-core checked and found absent,
  and the run that measures the other route.
- Zero Mutex, RwLock or spin: `cargo tree -p wasm-direct-capacity -e normal`
  lists zero spin on x86_64 Linux, Windows and macOS.
- The crate holds zero tasks, timers or loops: each read runs at its call and
  leaves zero works after it, so a program at rest spends zero CPU on it.
- Every literal in the `consts.rs` of its mod; a `교시` comment carries the
  order of each implementation; the style of wasm-direct-core in every line;
  rustfmt and clippy clean.
- Each mod stands frozen after its review: its files and its directory carry
  zero write bits.

## Case run

| Stage                                                                  | Answer |
| ---------------------------------------------------------------------- | ------ |
| rustfmt                                                                | clean  |
| clippy `-D warnings`, x86_64-unknown-linux-gnu, every target           | clean  |
| clippy `-D warnings`, x86_64-pc-windows-msvc, `-Zbuild-std=core,alloc` | clean  |
| clippy `-D warnings`, x86_64-apple-darwin, `-Zbuild-std=core,alloc`    | clean  |
| `capacity_of_this_machine`, `kernel_forms`, x86_64 Linux, io_uring eDMA kind | passed |
| `disks_of_this_machine`, `identity_forms`, x86_64 Linux, io_uring eDMA kind, twice | passed |
| `capacity_of_this_machine`, x86_64 Windows 11 VM, edma-windows         | passed |
| spin in the normal dependency tree, x86_64 Linux, Windows and macOS    | 0, 0, 0 |

## Review

- `capacity`: each read runs at its call and leaves zero works. Linux: the
  sysfs CPU list reports a statx size of one page and the procfs memory file
  of zero, so each read takes its count, 4,096 bytes for the list, the most a
  sysfs attribute holds, and 64 for the first line of `/proc/meminfo`, which
  takes at most 40; each file closes before the parse, and a file out of
  UTF-8 answers `InvalidData`. The list counts single CPUs and ranges such as
  `0-11,24-35` with or without a line end; an empty list, a reversed range, a
  part out of digits, an empty part and a count past `u32` answer
  `InvalidData`. The memory line answers its kibibytes in bytes; a first line
  of another name, without its unit or its number, or past `u64` in bytes
  answers `InvalidData`. An absent file answers `NotFound`. macOS: a nonzero
  status of sysctlbyname(3) for either value answers `NotFound` with both
  statuses; each value takes the size of its kernel type, 4 bytes for
  `hw.logicalcpu` and 8 for `hw.memsize`, and the null new value sets
  nothing. Windows: a count of zero from `GetActiveProcessorCount` or a zero
  status of `GlobalMemoryStatusEx` answers `NotFound` with both answers;
  `ALL_PROCESSOR_GROUPS` counts the cores of every group, past the 64 of one
  group; the status holds its 64 bytes with `dwLength` set in its first
  field. A core or memory added while the program runs shows at its next
  read. The precedents are wasm-direct-core `fs.rs:589-604`
  (`File::read_buf` over `builtins::pipe::pread`), `fs.rs:858-866`
  (`read_to_string`: open, read, close, answer) and `cpu/mod.rs:128-170`
  (`CpuSet::current`: one system call per platform under `cfg_select!`, its
  status matched into the answer).
- `os`: the external items alone, chosen by `cfg_select!` on the target:
  `sysctlbyname` of libSystem on macOS, `GetActiveProcessorCount` and
  `GlobalMemoryStatusEx` of kernel32 on Windows, none on Linux, where the
  eDMA reads of wasm-direct-core reach both values. Each item is
  `pub(crate)`, reached by `capacity` alone, with its ground right above its
  block. The form is the `unsafe extern "C"` block of wasm-direct-core
  `alloc/mod.rs:236-250`, each item with its doc line.
- `disk`: each read runs at its call and leaves zero works, so a machine at
  rest spends zero CPU on it. Each sysfs file takes `File::open`, one
  `pipe::pread` of one page and the close, the form of the sysfs CPU list of
  `capacity`, since the statx size of a sysfs file is one page above its
  text; a file the device lacks answers `None` through `NotFound`, and each
  other fault answers as it stands. `/proc/self/mounts` takes the paged
  reads of `volume`. The exceptional inputs: an identity text without
  digits, with a character outside hexadecimal and the separator, or with
  more than 32 digits answers `InvalidData` (`identity_forms`); a size out
  of form answers `InvalidData`; a namespace path of a multipath head shows
  `hidden` and stays out; a disk that holds a partition, a holder or a mount
  stays out; a namespace of NVMe over Fabrics answers a transport other
  than `pcie` and stays out. The mod exposes `Disk` alone, declared under
  `cfg_select!` for Linux in the crate root; it holds zero std, locks, spin
  or OS items, and its consts stand in `disk/consts.rs`.
