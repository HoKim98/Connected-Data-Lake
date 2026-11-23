# wasm-direct-fs-websocket

FS-over-WebSocket: the file commands of a mount and their completions in the
NVMe queue entries of wasm-direct-core, one command or one completion in each
binary message of a WebSocket.

This crate is a pull request to the user and to the industries that
wasm-direct-core serves. A mount of a remote volume needs one wire between
the driver that mounts it and the controller that holds its files. That wire
takes the queue entries an NVMe controller already reads: wasm-direct-core
holds the NVMe submission and completion entries of its own NVMe driver, and
this crate carries them over WebSocket with a file command set in the
custom range the NVMe entries keep, written in the form and the style of
wasm-direct-core.

## What it does

Each mod exposes one struct:

| Mod       | Struct    | Role                                                        |
| --------- | --------- | ----------------------------------------------------------- |
| `command` | `Command` | One file command: the NVMe submission entry, its path and its data in one binary message |
| `completion` | `Completion` | The completion of one file command: the NVMe completion entry and its data in one binary message |
| `controller` | `Controller` | The controller side of a mount: each command answered through the eDMA file works of wasm-direct-core, its completion appended to one binary message; `splice` answers a read with the descriptor, offset and count of its held file for the eDMA splice `copy_piped` |
| `record`  | `Record`  | One file or directory: the metadata of wasm-direct-core and its name, the data of a stat and of a listing |

`Command::new(opcode, cid, path, offset, length, data)` writes the NVMe
submission entry of wasm-direct-core (`sys::device::nvme::squeue::Entry`, 64
bytes) with the dwords of the NVM command set as `build_io_entry` of
wasm-direct-core writes them: the byte offset in Command Dwords 10 and 11
where a read or a write names its starting block, the byte count of a read
in Command Dword 12 where it names its block count, and the length of the
path in Command Dword 13. `encode` appends the entry, the path and the data
to one message; `decode` reads them back from a received message and
answers the opcode, the identifier, the offset, the length, the path and the
data.

`Completion::new(cid, value, data)` writes the NVMe completion entry of
wasm-direct-core (`sys::device::nvme::cqueue::Entry`, 16 bytes) for a
command that completed successfully: the identifier of the command, a value
of the command in Dword 0 and a Status Field of zero, with the data the
command answers after it. `Completion::fault(cid, kind)` writes the
completion of a command that failed: the Status Code Type 7h, Vendor
Specific, in bits 11:09 of the Status Field and the byte of the `ErrorKind`
of wasm-direct-core as the Status Code in bits 08:01, so every kind the
eDMA works of the controller answer crosses the wire as it stands.
`decode` reads a completion back, and `status()` answers `Ok`, the error of
its kind, or `InvalidData` for a Status Field of any other form.

`Record::new(metadata, name)` holds one file or directory: the
`FileMetadata` the `statx` work of wasm-direct-core answers on Linux, macOS
and Windows alike (the mode with the kind of the file, the time of the last
write and the size) and its name. `encode` appends 26 little-endian bytes
(the size, the seconds and the nanoseconds of the time, the mode and the
length of the name) and the name; `decode` reads the record at the head of
the data and answers the data after it. The completion of a stat carries one
record with an empty name, and the completion of a listing carries one
record per entry, one after another, so a mount lists a directory with the
metadata of every entry in one exchange. An entry whose metadata work
answers `PermissionDenied` or `ResourceBusy`, one the controller opens none
of, such as `System Volume Information` and `pagefile.sys` at the root of a
Windows volume or the links `cwd`, `exe` and `root` of a process of another
user of Linux, takes the record of the kind its listing names with zero
rights, zero bytes and the time of the epoch, in the form of
`FileMetadata::PIPE` of wasm-direct-core, so the listing answers every entry
its `listdir` stream names. The reach and the metadata of the entries go
through `join_all` in chunks of `WIDTH` (64) eDMA works at once and their
records follow the order of the stream, so in the Ubuntu x86_64 VM `ls -f` of
2,000 files through a drive takes 22 to 23 ms where one awaited `statx` per
entry took 49 to 189 ms.

`Controller::default()` stands for one mount, and
`controller.answer(message, completion, reach)` answers one command message
the way an NVMe controller answers an entry of its submission queue: it
decodes the `Command`, runs its work through the eDMA file works of
wasm-direct-core (`File::create`, `File::open` with `read_buf`, `write_to`
and `flush`, `builtins::fs::mkdir`, `rename`, `rmdir`, `unlink` and `statx`,
and the `listdir` stream with one `statx` per entry) and appends the
`Completion` with its data. Every path the work names, the path of the
command, the target of a rename and each entry of a listing, goes through
`reach` first, a core `AsyncFn(PathBuf) -> Result<PathBuf>`, so the side
that serves the mount places each path where its work runs (the controller
walks each one past the drives its own runtime serves); a fault of `reach`
answers as a fault of the work. A read appends the bytes of the file straight after the
entry, a failed work leaves its fault alone, and a message out of form
answers its error with nothing appended, so the side that serves the mount
ends the connection. A `READ` or a `WRITE` of the kind and the path of the
last one goes through the file that one opened, a `TIMES` of its path
keeps it open with its writeback running, and any other command
closes that file first, as `controller.close()` does at the end of the
mount, so a run of reads or writes walks and opens its file once. A run of
writes starts the writeback of its file through one eDMA fsync work of its
own (`spawn_local` of `builtins::fs::fsync`) each time 8 MiB of writes pass
and the one before has ended, and the command that ends the run awaits that
work before the file closes and answers its fault, so the disk writes the
run while its next writes arrive: the 256 MiB drive write with fsync in
data-pond-ubuntu rises from 566 to 660 MB/s by the medians of three rounds
in turn (1.17 times), the drive read and the direct 4 KiB reads at their
rates. A `WRITE` answers as soon as its work starts: its file and a copy
of its bytes move into one `spawn_local` work, and the next command, or
the end of the mount, takes the file back once that work ends through
`Controller::land`, a fault of the write answering as the fault of that
command, the way the writeback of the kernel answers a fault at the fsync
or close that follows; the side that serves the mount lands the write
ahead before it hands a large `READ` to its read owner, so every read
runs after the write before it. The answer of each write leaves while the
disk takes its bytes, so the two wakes of the io-wq worker that the
buffered write of ext4 takes leave the path of each request: the direct
4 KiB write of the drive rises from 62 to 84 MB/s by the medians of three
rounds in turn (1.35 times), the drive read from 799 to 901 MB/s, with
the write with fsync and the direct 4 KiB reads at their rates. The next
`WRITE` of the file on a range apart from the write ahead joins it with
zero wait, up to `AHEAD` (four) at once: its bytes move into one eDMA
`pwrite` of their own on the descriptor of the file, and that work then
takes the file and the outcome of the write before it, so the disk takes
the next write the moment the one before ends and the file closes after
them all, a dropped `Controller` among them; a write over the range ahead and
every other command land the writes ahead first, and the side that serves
the mount lands them for every command but a `WRITE`. The write with fsync
of the drive in data-pond-ubuntu rises from 645 to 685 MB/s by the medians
of three rounds in turn (1.06 times), the direct 4 KiB write from 163 to
185 MB/s (1.13 times), with the drive read and the 4 KiB reads at their
rates, and four writes ahead in place of two raise the write with fsync
from 703 to 799 MB/s (1.14 times), with every other rate kept. A `TIMES`
of the file of a run, the mtime a FUSE writeback sends inside a run of
writes, keeps that file open with its writeback running, which raises the
write with fsync from 569 to 657 MB/s (1.155 times). `RESIZE`
sets the size of the file through the one os
item of its platform (ftruncate(2) on Linux and macOS,
`SetFileInformationByHandle` with `FileEndOfFileInfo` on Windows) on the
descriptor of `File::open`, since wasm-direct-core holds no work that sets
the size of a file; a size past `i64::MAX` answers `InvalidInput`. `MODE`
and `OWNER` set the rights and the owner of an entry that stands through the
descriptor of an open of the entry itself under the parent `beneath` holds
link-free (fchmodat(2) of its `/proc` entry and fchownat(2) under
`AT_EMPTY_PATH` on Linux, fchmod(2) and fchown(2) of an `O_SYMLINK` open on
macOS), for the user the command names, the owner of the entry or the
superuser as chmod(2) and chown(2) admit them, so a path a user swaps for a
link to an entry of another user answers `PermissionDenied`; an entry of
Windows keeps the rights Windows hands down. `TIMES`
sets the modification time of a file or a directory to the seconds of the
offset and the nanoseconds of the length through the one os item of its
platform (utimensat(2) with `AT_SYMLINK_NOFOLLOW` on Linux and macOS, so a
symbolic link takes its time itself and its target keeps its own, the access
time left as it stands; `SetFileInformationByHandle` with
`FileBasicInfo` on Windows, on a handle of `CreateFileW` with
`FILE_FLAG_OPEN_REPARSE_POINT`, so a symbolic link takes its time itself
there too, every other time and the attributes left as they stand), since
wasm-direct-core holds no
work that sets a time, so a copy through a mount keeps the time of its
source. `LINK` gives a file the second name of the target path of the data
through link(2) on Linux and macOS and `CreateHardLinkW` on Windows, a taken
name answering `AlreadyExists`, so ln and tar x make their hard links through
a mount. `SYMLINK` makes a symbolic link at the path to the target of the
data, the text its maker wrote with zero reach, through symlink(2) on Linux
and macOS and `CreateSymbolicLinkW` on Windows (a link of a directory when the
`statx` work of wasm-direct-core reads a directory at the target beside the
link, a link of a file otherwise, each slash of the target a backslash, since
a Windows link target opens through backslashes alone), and `READLINK`
answers that text through the `read_link`
work of wasm-direct-core on Linux and macOS and through the print name of the
reparse point (`FSCTL_GET_REPARSE_POINT` of `DeviceIoControl` on a handle of
`CreateFileW` with `FILE_FLAG_OPEN_REPARSE_POINT`, each backslash a slash) on
Windows, where the `read_link` work answers `Unsupported`, so ln -s, readlink
and tar x make and read their links through a mount. `STAT`, `LIST` and
`REMOVE` read a symbolic link itself: the `read_link` work answers its target
first (the `statx` work of wasm-direct-core reads through a link on Linux and
macOS), and on Windows the `statx` work opens a reparse point itself and the
print name gives its size, so the record of a link carries the kind of a link
and the bytes of its target as its size, a listing takes that record for each
entry its `listdir` stream names a link, and a remove ends a dangling link and
a link to a directory alike, the link of a directory of Windows through the
`rmdir` work once GetFileAttributesW reads `FILE_ATTRIBUTE_DIRECTORY` on the
link itself. `NODE` makes the special file of the mode of the
length: a socket through the `bind_unix` work of wasm-direct-core, its
descriptor closed at once so its file stays, and a FIFO through mknod(2) on
Linux and macOS, since wasm-direct-core holds no work that makes a FIFO, so
mkfifo, tar x and the bind of a server make their special files through a
mount. On Windows `NODE` answers `Unsupported` while the Windows drive stands
부재. `CREATE`, `DIRECTORY`, `NODE` and `SYMLINK` name the owner of the entry
they make in their offset, the user in its high half and the group in its
low half, and `CREATE`, `DIRECTORY` and `NODE` its rights in their length:
on Linux and macOS each lands on the very entry the controller made, through
the descriptor it holds, past the umask of the process, since
wasm-direct-core holds no work that sets an owner or rights. `CREATE` makes
its file through an exclusive create (`O_EXCL`), so a symbolic or a hard
link a user puts at the path answers `AlreadyExists`, and fchown(2) and
fchmod(2) give that descriptor both; a directory and a FIFO open with
`O_NOFOLLOW`, a symbolic link through `O_PATH` on Linux and `O_SYMLINK` on
macOS, a socket through `O_PATH` and fchownat(2) and fchmodat(2) on Linux;
the record of each held descriptor (statx(2) on Linux, fstat(2) on macOS)
answers the kind the command made and one link before anything lands, else
the entry answers `AlreadyExists` and stays as it is. So a file a user
writes through a drive of the root service under `UMask=0077` stands that
user's own at its path, and a user who swaps the entry for a link to a file
of root through 1,000 creates leaves that file as it stands (open(2),
fchown(2), fchmod(2) and fchownat(2) 17 to 31 us a call against 1,543 us and
1,293 us a start of chown -h and chmod on Linux); a half of `u32::MAX` keeps
its owner as it stands, and on Windows each entry takes the access list its
directory passes on. Every command runs beneath the parent of its path with
each directory of the parent held: on Linux a walk of openat(2) under
`O_PATH | O_DIRECTORY | O_NOFOLLOW` from the start of the path down hands the
command its `/proc/self/fd` path, on macOS one open(2) of the whole prefix
under `O_NOFOLLOW_ANY` hands it the volfs path `/.vol/<device>/<inode>`, and
on Windows CreateFileW holds each directory of the parent under
`FILE_TRAVERSE` with no `FILE_SHARE_DELETE` while the command runs; a link or
a junction a user swaps in for a directory of the path answers
`NotADirectory` on Linux and Windows and the fault of `ELOOP` on macOS, and
the controller of a drive places a path that crosses a live drive with every
link kept as a name, so the same walk meets it. On Linux the walk keeps the
descriptor of each directory it passes, and their eDMA closes run through one
`join_all` beside the work of the command, so a path nine directories deep
reads 4 KiB direct through a drive in 84 to 87 us where one awaited close per
directory took 95 to 98 us.

The seventeen commands take the opcode of the NVMe command of the same purpose
where one exists, and nine opcodes of their own above `CustomCommandBase`,
split at the data-transfer bits as wasm-direct-core writes every opcode:

| Command     | Opcode                     | Work                                                  |
| ----------- | -------------------------- | ----------------------------------------------------- |
| `CREATE`    | `0b110001_01`              | creates an empty file of the owner and the rights     |
| `DIRECTORY` | `0b110010_01`              | creates a directory of the owner and the rights       |
| `FLUSH`     | NVMe Flush `0b000000_00`   | moves the writes of the file to its storage           |
| `LINK`      | `0b110110_01`              | gives the file the second name of the data            |
| `LIST`      | NVMe KV List `0b000001_10` | answers the entries of the directory                  |
| `MODE`      | `0b111010_01`              | sets the rights to the length for the asking owner    |
| `NODE`      | `0b111001_01`              | makes the FIFO or the socket of the mode of the length |
| `OWNER`     | `0b111011_01`              | sets the user and the group to the halves of the offset |
| `READ`      | NVMe Read `0b000000_10`    | answers the bytes from the offset on, up to the length |
| `READLINK`  | `0b111000_01`              | answers the target of the symbolic link               |
| `REMOVE`    | NVMe KV Delete `0b000100_00` | removes the file, the link or the empty directory   |
| `RENAME`    | `0b110011_01`              | moves the path to the target path of the data         |
| `RESIZE`    | `0b110100_01`              | sets the size of the file to the offset               |
| `STAT`      | NVMe KV Exist `0b000101_00` | answers the kind, the size and the times             |
| `SYMLINK`   | `0b110111_01`              | makes a symbolic link to the target of the data       |
| `TIMES`     | `0b110101_01`              | sets the modification time to the offset and length   |
| `WRITE`     | NVMe Write `0b000000_01`   | writes the data from the offset on                    |

## Why it stands as a crate

The wire belongs to two sides apart from the layout of either: the mount
driver of each platform (a drive letter on Windows, gvfs or a directory of
`/run` on Linux) submits the commands, and the controller that holds the
volume answers them. Both reach the same entries through this crate, and the
entries stay the ones of wasm-direct-core, so an NVMe command and a file
command share one form on the wire.

## The wasm-direct-core parts it carries out

| wasm-direct-core part                                          | Use                                              |
| -------------------------------------------------------------- | ------------------------------------------------ |
| `sys::device::nvme::squeue::{Entry, NvmeCommandOpcode}`        | the entry and the opcode of every command        |
| `sys::device::nvme::cqueue::Entry`                             | the entry of every completion                    |
| `fs::FileMetadata` and `time::Duration`                        | the metadata of every record, as `statx` answers it |
| `error::ErrorKind` as one `repr(u8)` byte (`zerocopy::transmute!`, `TryFromBytes`) and its silent `From<ErrorKind>` for `Error` | the Status Code of a fault and its error on the other side |
| `primitive::SplitPrimitive` (`low_half`, `high_half`, `from_halves`) | the byte offset across Command Dwords 10 and 11, the tag of a Windows reparse point from its two words |
| the `zerocopy` re-export (`FromBytes::read_from_prefix`, `IntoBytes::as_bytes`) | the entry as the 64 bytes at the head of a message |
| `error::bail`, `error::error` and `result::Result`            | every fault of a message with its kind           |
| `RuntimeBuilder::try_default` and the eDMA backend of each platform | the case binary on the shipped runtime      |
| `fs::File::open` with `FileOptions`, `read_buf`, `write_to`, `flush` and `close`; `builtins::fs` (`mkdir`, `rename`, `rmdir`, `unlink`, `statx`) and the `listdir` stream | the work of every command of a mount |
| `fd::AsRawFd` of `fs::File`, the Windows descriptor as the bits of its `HANDLE` | the descriptor the os item of `RESIZE` sets the size of |

## Principles kept

- `#![no_std]` with `alloc`; zero `std` paths, zero locks, zero atomics.
- One dependency, `wasm-direct-core`, with its features `alloc`,
  `builtins-fs` and `builtins-pipe`; the cases add
  `foreign-lang-items` and `runtime` with the eDMA backend each target ships
  (`edma-io-uring` on Linux, `edma-windows` on Windows), since the case
  binary links `std` beneath its harness; the macOS cases run on the async
  Darwin eDMA kind of wasm-direct-core.
- Every literal stands in the `consts.rs` of its mod; the opcodes of the
  NVMe commands come from wasm-direct-core by name.
- `command`, `completion`, `controller` and `record` hold no timer or poll,
  and the one writeback work of `controller` lives only inside a run of
  writes, so the crate spends zero CPU at rest.
- Each mod stands frozen after its review: its files and its directory carry
  zero write bits.

## Case run

| Stage                                                          | Answer   |
| -------------------------------------------------------------- | -------- |
| `rustfmt --edition 2024 --check`                               | 0        |
| `cargo clippy` x86_64 Linux, every target, `-D warnings`       | 0        |
| the lib cases, x86_64 Linux io_uring                           | 10 passed |
| the lib cases, x86_64 Windows 11 VM edma-windows               | 10 passed, the node case standing for unix |
| the lib cases, x86_64 macOS 15 VM                              | 10 passed on edma-kqueue |
| `cargo clippy --lib` x86_64 Windows and macOS, `-D warnings`   | 0, 0     |
| `cargo tree -e normal`, Linux, Windows and macOS: `spin`       | 0, 0, 0  |

## Review

- `command`: the entry takes the 64 bytes of `squeue::Entry` in the order of
  its fields, so the opcode stands at byte 0, the identifier at bytes 2 and
  3, the offset at bytes 40 to 47, the length at bytes 48 to 51 and the path
  length at bytes 52 to 55, each in the byte order of the machine, the
  little-endian order NVMe names on x86_64 and aarch64 alike. A
  path beyond the 32 bits of Command Dword 13 answers `InvalidInput` before
  any byte leaves. A message shorter than the entry, a path length past the
  end of the message and a path outside UTF-8 answer `InvalidData`; an empty
  path and empty data stand. The command reads the opcode as it stands, so
  the side that answers it decides each opcode it serves.
- `completion`: the entry takes the 16 bytes of `cqueue::Entry`, so the
  value stands at bytes 0 to 3, the identifier at bytes 12 and 13 and the
  Status Field at bytes 14 and 15. A fault carries zero data. Every byte that
  `ErrorKind` holds a kind for reads back to that kind; a Status Field of
  another Status Code Type, with the Phase Tag, with a bit above the type
  (Command Retry Delay, More, DNR) or with a code outside the kinds
  answers `InvalidData`, and a message shorter than the entry answers
  `InvalidData` at `decode`.
- `record`: the record writes its fields in little-endian order whatever the
  machine. A name beyond the 16 bits of its length answers `InvalidInput`
  before any byte leaves, and a name of exactly 65,535 bytes stands, beyond
  the longest name of every file system the controller serves (255 bytes on
  Linux, 255 UTF-16 units on Windows and macOS, at most 765 UTF-8 bytes).
  Data shorter than the 26 bytes, a name length past the end of the data and
  a name outside UTF-8 answer `InvalidData`. The time keeps the seconds and
  the nanoseconds as `statx` answers them, before 1970 too.
- Both entries hold no length of their data: the data runs to the end of the
  message. A side that answers a read encodes the entry with empty data and
  reads the file straight into the same message after it, and a side that
  writes encodes the command with empty data and appends the bytes the same
  way, so a read or a write crosses with zero copies of its bytes beyond the
  read itself; a read that fails clears the message and encodes its fault.
- Both mods hold zero platform code: the layout follows `repr(C)` of the
  wasm-direct-core entries and the byte order of the machine, the same on
  x86_64 Linux, Windows and macOS and on aarch64.
- `controller`: every command opens what it works on and closes it through
  `close` on every path, so zero descriptors stay to a drop; a failed work
  answers the fault of its kind with zero data, an absent path `NotFound`
  from its open. `RESIZE` cuts a file and extends it with zeros on the
  descriptor of a write open, and a size past `i64::MAX` answers
  `InvalidInput` (ftruncate answers `EINVAL`, SetFileInformationByHandle
  zero). `MODE` and `OWNER` read back in the stat of a file and of a
  directory, and a mode or an owner another user asks answers
  `PermissionDenied` with the file kept (`rights_of_a_mount`). `TIMES` reads
  back in the stat of the file and of the directory
  it sets, a time of an absent entry of a standing directory answers the
  `NotFound` of the kernel, as every failure of ftruncate(2) and
  utimensat(2) answers its own error on Linux and macOS, and a Windows time
  at or before 1601-01-01 answers
  `InvalidInput`. Its one user, the mount route of the controller, hands each binary
  message to the `Controller` of its mount, sends back the completion it
  appends and closes it when the mount ends.
- `os`: the items of each platform, each with its order, the routes of
  wasm-direct-core it measured and their numbers above it: a start of
  truncate(1) or fsutil costs a process start for each resize (1,560 us on
  Linux, 5,000 us on macOS, 21,988 us on Windows), and the rewrite of the
  kept head carries the whole head through memory (96,974 us and 32 MiB for
  64 MiB set to 32 MiB on Linux), against 28 us for the call on Linux.
