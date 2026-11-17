# wasm-direct-host

The identity and the name of the host a program runs on, read once from the
operating system on wasm-direct-core eDMA.

This crate is a pull request to the user and to the industries that
wasm-direct-core serves. It offers the one fact every program that names a
machine needs before any other: which machine it runs on, as the 128-bit
identity the operating system keeps for that machine and its host name,
written in the form and the style of wasm-direct-core, and it asks for review
toward wasm-direct-core on that ground.

## What it does

Each mod exposes one struct:

| Mod    | Struct | Role                                                                          |
| ------ | ------ | ----------------------------------------------------------------------------- |
| `host` | `Host` | The 128-bit identity of the machine and its host name, read once              |

`Host::read().await` reads both values once:

| Platform | Identity                                                     | Host name                                               |
| -------- | ------------------------------------------------------------ | ------------------------------------------------------- |
| Linux    | `/etc/machine-id` through one eDMA read                      | `/proc/sys/kernel/hostname` through one eDMA read       |
| macOS    | the hardware UUID through gethostuuid(2)                     | the kernel host name through gethostname(3)             |
| Windows  | `MachineGuid` of `HKEY_LOCAL_MACHINE` through `RegGetValueA` | the DNS host name `Hostname` of Tcpip through `RegGetValueA` |

`id()` answers the identity as the 128 bits of its UUID, so a caller names a
machine, a disk or a mount point by a value that stays the same over every
start and every program of that machine; `name()` answers the host name
without blanks after it, the form a person reads.

The os mod `os` holds the external items of the platform that `Host` must use,
each defined with its ground right above it, and nothing else; `host` reaches
the platform through it alone:

| Platform | Item                               | Library   | Ground                                                                                                |
| -------- | ---------------------------------- | --------- | ----------------------------------------------------------------------------------------------------- |
| macOS    | `gethostuuid(2)`, `gethostname(3)` | libSystem | no file holds either value; `ioreg` 17.85 ms and `hostname` 3.99 ms each through the process builtins |
| Windows  | `RegGetValueA`                     | advapi32  | the hive file answers os error 32; `reg.exe` 19.69 ms per value against 1.91 ms in process            |

## Why it stands as a crate

wasm-direct-core reaches files, sockets, pipes, processes and clocks through
its eDMA builtins, and none of them names the machine. Every program that
keeps resources apart across machines needs that name first: a controller
keys itself in a relay by it, a file system names the disks and the mount
directories of each machine by it, a VPN names its peers by it, and a
telemetry or cluster member of any other industry keys its rows by it. Each of
them would otherwise read three platforms its own way. One crate gives all of
them one value, read through eDMA where the operating system keeps it in a
file and through one proven system call where it keeps it in the kernel or
the registry.

## The wasm-direct-core parts it carries out

| wasm-direct-core part                                                | Where                                                    |
| -------------------------------------------------------------------- | -------------------------------------------------------- |
| `fs::read_to_string`                                                 | the one eDMA read of `/etc/machine-id`                   |
| `fs::File::open` with `FileOptions::read_only`                       | the procfs host name with its statx metadata             |
| `builtins::pipe::pread` of a count over `fd::AsRawFd`                | the eDMA read of the procfs host name, statx size zero   |
| `fs::File::close`                                                    | the close of the procfs file before the answer           |
| `path::PathBuf::try_new`                                             | the two procfs and etc paths                             |
| `error::Error::InvalidData`, `error::bail!`                          | a value out of form, a system call that answers nonzero  |
| `RuntimeBuilder::try_default()`, `build_local()`, `block_on`         | the mod-local case on the default eDMA runtime           |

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
- Zero Mutex, RwLock or spin: `cargo tree -p wasm-direct-host -e normal` lists
  zero spin on x86_64 Linux, Windows and macOS.
- The crate holds zero tasks, timers or loops: one read at the start and zero
  works after it, so a program at rest spends zero CPU on it.
- Every literal in the `consts.rs` of its mod; a `교시` comment carries the
  order of each implementation; the style of wasm-direct-core in every line;
  rustfmt and clippy clean.
- Each mod stands frozen after its review: its files and its directory carry
  zero write bits.

## Case run

| Stage                                                                  | Answer   |
| ---------------------------------------------------------------------- | -------- |
| rustfmt                                                                | clean    |
| clippy `-D warnings`, x86_64-unknown-linux-gnu, every target           | clean    |
| clippy `-D warnings`, x86_64-pc-windows-msvc, `-Zbuild-std=core,alloc` | clean    |
| clippy `-D warnings`, x86_64-apple-darwin, `-Zbuild-std=core,alloc`    | clean    |
| `host_of_this_machine`, x86_64 Linux, io_uring eDMA kind               | passed   |
| `host_of_this_machine`, x86_64 Windows 11 VM, edma-windows             | passed   |
| `Host::read` inside the identity cases of wasm-direct-controller, x86_64 macOS 15 VM | open: the async Darwin eDMA kind of wasm-direct-core |
| `host_of_this_machine`, x86_64 macOS 15 VM                             | open: the async Darwin eDMA kind of wasm-direct-core |
| spin in the normal dependency tree, x86_64 Linux, Windows and macOS    | 0, 0, 0  |

## Review

- `host`: one read at the start and zero works after it. Linux: an absent
  `/etc/machine-id` answers `NotFound`; an empty file, the `uninitialized` of
  a first boot, a value out of hexadecimal or past 32 digits answer
  `InvalidData`; a value of fewer than 32 digits, which machine-id(5) leaves
  out, reads zero-padded, and capital digits read as the same value. The
  procfs host name reports a statx size of zero, so the read takes the count
  of 65 bytes, the 64 of `HOST_NAME_MAX` with its line end, and the kernel
  answers the whole name in that one read; the file closes before the answer,
  the line end leaves, and a name out of UTF-8 answers `InvalidData`. macOS: a
  nonzero answer of gethostuuid(2) or gethostname(3) answers `NotFound` with
  both answers; a wait of zero answers at once, and a host name that fills the
  256 bytes without its NUL stands whole. Windows: a nonzero status of
  `RegGetValueA`, an absent key or value, answers `NotFound` with the status;
  `RRF_RT_REG_SZ` takes strings alone and ends them with NUL inside the 256
  bytes, which hold the 37 bytes of a GUID and the 64 of a DNS host name; the
  dashes of `MachineGuid` leave before the parse. A host name changed while
  the program runs shows at its next read. The precedents are wasm-direct-core
  `fs.rs:858-866` (`read_to_string`: open, read, close, answer) and
  `fs.rs:589-604` (`File::read_buf` over `builtins::pipe::pread`).
- `os`: the external items alone, chosen by `cfg_select!` on the target:
  `gethostuuid` and `gethostname` of libSystem on macOS, `RegGetValueA` of
  advapi32 on Windows, none on Linux, where the eDMA reads of wasm-direct-core
  reach both values. Each item is `pub(crate)`, reached by `host` alone, with
  its ground right above its block. The form is the `unsafe extern "C"` block
  of wasm-direct-core `alloc/mod.rs:236-250`, each item with its doc line.
