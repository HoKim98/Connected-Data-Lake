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
| `controller` | `Controller` | The controller side of a mount: each command answered through the eDMA file works of wasm-direct-core, its completion appended to one binary message |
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
metadata of every entry in one exchange.

`Controller::answer(message, completion)` answers one command message the
way an NVMe controller answers an entry of its submission queue: it decodes
the `Command`, runs its work through the eDMA file works of wasm-direct-core
(`File::create`, `File::open` with `read_buf`, `write_to` and `flush`,
`builtins::fs::mkdir`, `rename`, `rmdir`, `unlink` and `statx`, and the
`listdir` stream with one `statx` per entry) and appends the `Completion`
with its data. A read appends the bytes of the file straight after the
entry, a failed work leaves its fault alone, and a message out of form
answers its error with nothing appended, so the side that serves the mount
ends the connection. `RESIZE` sets the size of the file through the one os
item of its platform (ftruncate(2) on Linux and macOS,
`SetFileInformationByHandle` with `FileEndOfFileInfo` on Windows) on the
descriptor of `File::open`, since wasm-direct-core holds no work that sets
the size of a file; a size past `i64::MAX` answers `InvalidInput`.

The ten commands take the opcode of the NVMe command of the same purpose
where one exists, and four opcodes of their own above `CustomCommandBase`,
split at the data-transfer bits as wasm-direct-core writes every opcode:

| Command     | Opcode                     | Work                                                  |
| ----------- | -------------------------- | ----------------------------------------------------- |
| `CREATE`    | `0b110001_01`              | creates an empty file at the path                     |
| `DIRECTORY` | `0b110010_01`              | creates a directory at the path                       |
| `FLUSH`     | NVMe Flush `0b000000_00`   | moves the writes of the file to its storage           |
| `LIST`      | NVMe KV List `0b000001_10` | answers the entries of the directory                  |
| `READ`      | NVMe Read `0b000000_10`    | answers the bytes from the offset on, up to the length |
| `REMOVE`    | NVMe KV Delete `0b000100_00` | removes the file or the empty directory             |
| `RENAME`    | `0b110011_01`              | moves the path to the target path of the data         |
| `RESIZE`    | `0b110100_01`              | sets the size of the file to the offset               |
| `STAT`      | NVMe KV Exist `0b000101_00` | answers the kind, the size and the times             |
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
| `primitive::SplitPrimitive` (`low_half`, `high_half`, `from_halves`) | the byte offset across Command Dwords 10 and 11 |
| the `zerocopy` re-export (`FromBytes::read_from_prefix`, `IntoBytes::as_bytes`) | the entry as the 64 bytes at the head of a message |
| `error::bail` and `result::Result`                             | every fault of a message with its kind           |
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
- `command`, `completion`, `controller` and `record` hold no task, timer or
  poll, so the crate spends zero CPU at rest.
- Each mod stands frozen after its review: its files and its directory carry
  zero write bits.

## Case run

| Stage                                                          | Answer   |
| -------------------------------------------------------------- | -------- |
| `rustfmt --edition 2024 --check`                               | 0        |
| `cargo clippy` x86_64 Linux, every target, `-D warnings`       | 0        |
| the lib cases, x86_64 Linux io_uring                           | 9 passed |
| the lib cases, x86_64 Windows 11 VM edma-windows               | 9 passed |
| the lib cases, x86_64 macOS 15 VM                              | 9 passed on edma-kqueue |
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
  zero). Its one user, the mount route of the controller, hands each binary
  message to `Controller::answer` and sends back the completion it appends.
- `os`: one item for each platform, each with its order, the routes of
  wasm-direct-core it measured and their numbers above it: a start of
  truncate(1) or fsutil costs a process start for each resize (1,560 us on
  Linux, 5,000 us on macOS, 21,988 us on Windows), and the rewrite of the
  kept head carries the whole head through memory (96,974 us and 32 MiB for
  64 MiB set to 32 MiB on Linux), against 28 us for the call on Linux.
