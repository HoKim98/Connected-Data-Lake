# wasm-direct-nvme-target

An NVMe target on the eDMA sockets and files of wasm-direct-core: the NVMe/TCP
transport through which the NVMe host driver of a kernel reaches a namespace,
and the namespace that answers the NVM command set on a file or a block
device.

This crate is a pull request to the user and to the industries that
wasm-direct-core serves. Every storage stack that hands a disk across a
network, every remote block device, every disaggregated storage service and
every virtual machine host that exports a volume needs the same two parts:
a namespace that answers NVMe commands on local storage, and a transport that
the NVMe host driver of the operating system already speaks. This crate gives
both in the form and the style of wasm-direct-core, with zero OS items, and it
asks for review toward wasm-direct-core on that ground.

## What it does

Each mod exposes one struct:

| Mod         | Struct      | Role                                                                                   |
| ----------- | ----------- | -------------------------------------------------------------------------------------- |
| `namespace` | `Namespace` | The NVM command set on a file or a block device, one eDMA work per command             |
| `tcp`       | `Target`    | The NVMe/TCP transport of a controller of one namespace, one task per queue of a host |

| Call                                          | Work                                                                                                   |
| --------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `Namespace::open(&path, bytes, id).await`     | opens the file or block device through the eDMA open for reads and writes, as the whole 4096-byte blocks of `bytes`, named by the 128 bits of `id` |
| `namespace.answer(&entry, data, &mut read).await` | answers one command, its entry and in-capsule data, with its completion entry: Read through one `builtins::pipe::pread`, Write through one `builtins::pipe::pwrite`, and each time 2 MiB of Writes pass with the writeback work before ended, one more writeback work of its own (`future::spawn_local` of `builtins::fs::fsync`), so the disk writes a run of Writes while its next Writes arrive (the 256 MiB block drive write with fsync in data-pond-ubuntu at 780 MB/s against 602 MB/s without it, 1.30 times; with 2 MiB at 892 MB/s against 726 MB/s with 8 MiB and 724 MB/s with 32 MiB, by the medians of three rounds in turn), Flush through `builtins::fs::fsync` after that work, Identify Namespace in place; the bytes of a Read land straight after the bytes `read` already holds |
| `namespace.splice(&entry)`                    | the device, byte offset, byte count and completion entry of a Read of more than one logical block inside the namespace, after it starts the read ahead of the 4 MiB behind it, so the caller moves its blocks from the page cache of the device to its socket through `builtins::pipe::copy_piped` with zero copies of its own; every other command answers `None` and goes to `answer` |
| `namespace.receive(&entry, fd, count).await` | answers a Write of the namespace whose `count` bytes of data still wait on the socket `fd` with its completion entry: those bytes from `fd` to the device inside the kernel through `builtins::pipe::copy_piped`, then the writeback of `answer`; any other command or count answers `None` |
| `namespace.close().await`                     | the eDMA close of the device                                                                           |
| `Target::bind(address).await`                 | the eDMA bind and listen of the TCP socket of the target                                               |
| `target.run(namespace).await`                 | the eDMA multishot accept; each connection, one queue of the host, runs on a task of its own spawned through wasm-direct-core and hands each namespace command to the `AsyncFn` `namespace` with the state of its connection, taken at its `Default` and dropped at its end, and the buffer of its answer with the index of its capsule there |

The target answers the controller commands itself: the ICReq of each
connection, the Fabrics Connect, Property Get and Property Set of the
Controller Capabilities, Version, Configuration and Status, the Identify of
the controller, the active namespace list and the namespace descriptors, the
Number of Queues, every log page as zeros, Keep Alive and Abort; it holds the
Asynchronous Event Request of the host, since the controller raises zero
events. It hands the Identify Namespace and each Read, Write and Flush to the
namespace the caller gives, entry and in-capsule data together: the very
message an NVMe-over-WebSocket mount carries to the machine that holds the
disk. The rest of each CapsuleCmd lands behind the room of the C2H header in
the buffer of its answer, so the namespace takes that capsule in place from
the index the call names and answers into the same buffer from that index
on; the block drive of a mount sends the capsule to its link as it stands,
one copy of up to 1 MiB fewer per Write: in the Ubuntu x86_64 VM, by the
median of six rounds in turn, 1 MiB direct writes with fsync at 858 MB/s
against 779 MB/s and 1 MiB direct reads at 980 MB/s against 964 MB/s.
A Read of more than one logical block passes through the kernel on both
sides of the link: the target writes the header of its C2HData PDU into the
room in front of the capsule and hands the namespace the connection as well,
so the block drive moves the bytes of the answer from its link to that
connection through `copy_piped` of wasm-direct-core, and
`namespace.splice(&entry)` names the device, the offset, the count and the
completion entry of that Read, so the far side moves its blocks from the page
cache of the device to its socket through the same splice; a Read of one
logical block keeps its bytes in the buffer of its answer. In the Ubuntu
x86_64 VM, by the median of five rounds in turn, 1 MiB direct reads at
1,443 MB/s against 985 MB/s, 1 MiB direct writes with fsync at 873 MB/s
against 859 MB/s and 4 KiB direct reads at 59 MB/s against 56 MB/s.

A Write whose entry arrives ahead of the rest of its data hands the namespace
the connection with that rest still on it, so the block drive moves those
bytes from the connection to its link inside the kernel, behind the head of
its message, and the namespace takes them from its link to the device inside
the kernel through `namespace.receive`: in the Ubuntu x86_64 VM, by the
median of five rounds in turn,
1 MiB direct writes with fsync at 1083 MB/s against 837 MB/s.

The namespace counts the bytes of its Writes, and once they reach 1 GiB
(`WRITEBACK`) and the writeback work before them has ended, it starts one
eDMA fsync work of the device beside the commands that follow, so the device
writes its dirty pages back while the next Writes move, the fault of that
work answers the command that awaits it, and the device closes only after
it: in the Ubuntu x86_64 VM, by the median of five rounds in turn, 1 MiB
direct writes with fsync at 839 MB/s against 767 MB/s with one such work
each 2 MiB.

The Maximum Data Transfer Size of 1 MiB and an I/O Queue Command Capsule
Supported Size that holds it place the data of every write inside its command
capsule, so a command that arrives whole takes one eDMA receive of its PDU on
first progress behind the room of its C2H header (the bytes of the PDUs after
it held for the next turn, any rest of a longer PDU in one more receive), one
receive of at most its header, its entry and one logical block, so a write of
more than one logical block leaves the rest of its data on the connection for
the namespace, one
eDMA work of the namespace and one eDMA send of its C2HData and CapsuleResp
PDUs together; that one receive raises 4 KiB direct reads of a drive to
59 MB/s against 54 MB/s in two receives, with 1 MiB reads at 1486 MB/s
against 1549 MB/s and 1 MiB writes at 812 MB/s against 797 MB/s, the medians
of five rounds in turn. Each queue waits on its eDMA receive
and the target on its eDMA accept, so a target at rest spends zero CPU; a host
connected with `keep_alive_tmo=0` sends zero commands at rest.

The host splits a 1 MiB direct read of a buffer of 257 pages into a Read of
1,044,480 bytes and a Read of the 4,096 bytes right behind it, both in one
eDMA receive of the target, which serves the pair as one Read of the
namespace: the bytes of the first pass to the connection inside the kernel
behind the header of its C2HData PDU, the bytes of the second follow in a
C2HData PDU of their own, and one CapsuleResp answers each command. In the
Ubuntu x86_64 VM, by the median of five rounds in turn, 1 MiB direct reads at
1988 MB/s against 1881 MB/s.

Each Read of more than one logical block starts the read ahead of the 32 MiB
behind it: `copy_piped` works of 1 MiB each, spawned beside the commands that
follow, move those blocks from the device to the null device, 32 at most in
flight, so the device reads them into its page cache while the Read moves,
and the next Read of the run splices them from there. Each of the last four runs
of Reads keeps its own mark, so four readers of distinct ranges find their
next blocks read ahead. In the Ubuntu x86_64
VM, by the median of five rounds in turn, 1 MiB direct reads at 1747 MB/s
against 1528 MB/s.

The NVMe host driver of Linux reaches the target through one write of the
Fabrics options to `/dev/nvme-fabrics`, for example
`transport=tcp,traddr=127.0.0.1,trsvcid=17351,nqn=<nqn>,nr_io_queues=1,keep_alive_tmo=0`,
and shows the namespace as `/dev/nvme<N>n1`; one write of `1` to
`/sys/class/nvme/nvme<N>/delete_controller` ends it.

## OS items

Zero. Every byte moves through an eDMA work of wasm-direct-core: the socket
bind, listen, multishot accept, receive and send, the file open, pread,
pwrite, fsync and close, and the task spawn of each connection.

## Why it stands as a crate

The namespace and the transport serve any crate that hands storage to an
NVMe host: a remote block device of a mount, a volume of a virtual machine, a
disk image served from object storage. Each half stands on its own: the
namespace answers the message of a command wherever it comes from (a TCP
connection, a WebSocket, a guest ring), and the target hands its commands to
any `AsyncFn` of the caller. Neither needs anything of the program that holds
them.

## The wasm-direct-core parts it carries out

- `sys::device::nvme::squeue::Entry` and `NvmeCommandOpcode` for every
  command, read with the dwords as `build_io_entry`
  (`crates/wasm-direct-core/src/sys/device/nvme/device.rs:33`) writes them:
  the Starting LBA in Command Dwords 10 and 11, the 0's based Number of
  Logical Blocks in Command Dword 12.
- `sys::device::nvme::cqueue::Entry` for every completion.
- The Identify Namespace data structure written in the layout
  `NvmeNamespaceIdentity` (`crates/wasm-direct-core/src/sys/device/nvme/controller.rs:352`)
  reads: NSZE, NCAP, NUSE, the LBA Format, and the text fields in the layout
  `NvmeControllerIdentity` reads.
- `builtins::socket::bind_tcp`, `listen`, `recv` with a full transfer,
  `send_exact`, `builtins::socket_stream::accept_multishot`.
- `builtins::fs::open_file`, `fsync`, `builtins::pipe::pread`, `pwrite`.
- `future::spawn_local`, the task spawn of the user's design: "동기화나 lock
  이 필요한 모든 작업은 lock 이 아니라 wasm-direct-core task spawn + pipe2 로
  io_uring 이나 NVMe 와 같이 해당 작업담당자 task 를 전용으로 만들어 작업을
  비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
- `::wasm_direct_core::tracing::warn!` for a connection that ends in an error
  and a work of the namespace that answers one.

## Principles kept

- `#![no_std]` with `alloc`; zero `std` paths, zero locks, zero spin, zero
  interior mutability: the namespace of the target is shared by its tasks
  through `Rc` and called through `&`.
- Every byte of every command moves through an eDMA work of wasm-direct-core.
- Every value of the specifications stands in `src/namespace/consts.rs` and
  `src/tcp/consts.rs`.
- The one dependency is wasm-direct-core.

## Case run

| Stage                                                                       | Answer |
| --------------------------------------------------------------------------- | ------ |
| rustfmt                                                                     | clean  |
| clippy `-D warnings`, x86_64-unknown-linux-gnu, every target                | clean  |
| clippy `-D warnings`, x86_64-apple-darwin, `-Zbuild-std`                    | clean  |
| clippy `-D warnings`, x86_64-pc-windows-msvc, `-Zbuild-std`                 | clean  |
| `namespace::cases::commands_of_a_namespace`, x86_64 Linux, io_uring eDMA kind, twice | passed |
| `namespace::cases::commands_of_a_namespace`, x86_64 macOS 15, kqueue eDMA kind, twice | passed |
| `namespace::cases::commands_of_a_namespace`, Windows 11 x86_64, windows eDMA kind, twice | passed |
| `tcp::cases::host_of_linux`, x86_64 Linux 7.0 as root with `nvme-tcp`, io_uring eDMA kind, twice | passed |
| spin in the normal dependency tree, x86_64 Linux                            | 0      |

`namespace::cases::commands_of_a_namespace` opens a namespace of 64 blocks on
a file: a size under one block answers `InvalidInput`, Identify Namespace
names 64 blocks of 4096 bytes and the identity, a Write of two blocks reads
back straight after the bytes the caller held, the last block reads whole, a
range one block past it and a range that overflows answer LBA Out of Range, a
Write whose data differs from its blocks answers Data SGL Length Invalid, a
Flush stands, and Write Zeroes answers Invalid Command Opcode.

`tcp::cases::host_of_linux` serves a namespace of 16 MiB on a file at
`127.0.0.1:17351`: the NVMe host driver of Linux connects its admin queue and
one I/O queue through one eDMA write to `/dev/nvme-fabrics`, a block written
into the file ahead reads whole through `/dev/nvme<N>n1`, a block written
through the block device and its fsync stands in the file, and one eDMA write
to `delete_controller` ends the controller and its block device.

## Review

- Each command in range moves exactly its blocks: the range check adds the
  0's based count with `checked_add`, so a Starting LBA near `u64::MAX`
  answers LBA Out of Range, and a short pread or pwrite answers Internal
  Error, which the host retries, with the bytes of `read` cut back.
- A PDU longer than the largest command capsule, shorter than its header or
  cut by the close of the host ends its connection; a PDU besides an ICReq
  and a CapsuleCmd (an H2CTermReq) ends it too, since the target sends zero
  R2T PDUs, and so does a capsule whose data stands anywhere but right
  behind its entry, since the ICResp names a Controller PDU Data Alignment
  of zero.
- The first command of each connection is its Connect; any other answers
  Command Sequence Error, and data short of the Subsystem NQN answers Connect
  Invalid Parameters.
- The Identify Controller names the Subsystem NQN of the Connect, so the host
  finds the subsystem it asked for.
