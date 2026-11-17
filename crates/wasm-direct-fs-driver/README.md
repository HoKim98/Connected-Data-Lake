# wasm-direct-fs-driver

The mount driver of FS-over-WebSocket: the drive of a resource of a
controller on the machine, each file work of the drive one command of a
WebSocket to that controller.

This crate is a pull request to the user and to the industries that
wasm-direct-core serves. A volume of one machine shows on another machine as
a drive of its own: an editor opens its files, a file manager lists its
directories, and every byte travels as the NVMe queue entries that
`wasm-direct-fs-websocket` carries. The driver is the host side of that wire,
the way an NVMe host driver is the host side of a submission queue: the
kernel hands it each file work, it submits one command and reaps one
completion, and it answers the kernel.

## What it does

- `Link` holds one connection to a controller, upgraded to a WebSocket at
  `GET /v1/mount` (RFC 6455 clause 4.1). `Link::ask` sends one command as one
  binary message through `WebSocketFrame` of wasm-direct-http and reads the
  binary message that answers it, its length in 7, 16 or 64 bits (RFC 6455
  clause 5.2). The closing frame of a stopping controller answers
  `ConnectionAborted`.
- `Fuse` is the drive on Linux. `Fuse::mount` opens /dev/fuse through the
  eDMA open of wasm-direct-core and mounts the resource at a directory as the
  file system `fuse.data-pond` with `allow_other`, so every user of the
  machine reaches it with every right. `Fuse::serve` reads each request of the
  kernel through one eDMA read of /dev/fuse and answers it through one eDMA
  write: `LOOKUP`, `GETATTR` and `SETATTR` through `STAT` (and `RESIZE` for a
  new size), `MKDIR` through `DIRECTORY`, `CREATE`, `UNLINK` and `RMDIR`
  through `REMOVE`, `RENAME` and `RENAME2`, `READ`, `WRITE`, `READDIR` through
  `LIST`, `FSYNC` through `FLUSH`, and `INIT`, `OPEN`, `OPENDIR`, `STATFS`,
  `ACCESS`, `FLUSH`, `RELEASE` and `RELEASEDIR` within the drive. Each node of
  the kernel names the path its lookup found, and a rename moves every node
  below it. `Fuse::unmount` detaches the drive, the pending read of /dev/fuse
  answers, and `serve` closes the device and the link.
- The errno of each answer comes from the `ErrorKind` of the completion of
  the command, so an absent file reads `ENOENT` and a full volume `ENOSPC` on
  the machine of the drive.

## Why it stands as a crate

Every drive of the controller, on every platform, speaks the same wire to the
controller that holds the resource: `Link` serves the FUSE drive on Linux and
each drive that follows on Windows. A crate of the host side of
FS-over-WebSocket serves any program that mounts a volume of a machine that
runs `Controller` of `wasm-direct-fs-websocket`, the controller of Data Pond
among them.

## The wasm-direct-core parts it carries out

- The eDMA open of `builtins::fs::open_file` with `FileOptions::read_write`
  for /dev/fuse, and the eDMA `builtins::pipe::read` and
  `builtins::pipe::write` for each request and answer: while no file work
  comes, the one read waits in the eDMA kind of wasm-direct-core, so a drive
  at rest spends zero CPU. The read completes at its first progress
  (`nonblock`), so each read answers one request of the kernel.
- The eDMA socket works `connect_tcp`, `send_exact` and `recv_buf_exact` for
  the link, and `WebSocketFrame::new` and `WebSocketFrame::send` of
  wasm-direct-http for each command.
- `PathBuf` of wasm-direct-core for every C string the kernel takes, its
  `as_ptr` naming the terminated bytes.
- The NVMe opcodes of wasm-direct-core through `Command`, `Completion` and
  `Record` of `wasm-direct-fs-websocket`.

## Principles kept

- Zero std, zero locks, zero spin: the drive owns its nodes in the one task of
  `serve`, and each request waits on its eDMA read.
- Dependencies of the wasm-direct-core family and the rebuilt
  `wasm-direct-fs-websocket` alone; the cases run on the eDMA runtime as
  wasm-direct-core ships it.
- The os mod holds mount(2) and umount2(2) alone, each with its ground above
  it: wasm-direct-core holds zero mount works, the spawn of wasm-direct-core
  hands a child its three standard streams alone, and `mount -i -t fuse -o
  fd=3` beside a closed descriptor 3 answers status 32 on Linux.
- Every value of the FUSE protocol and of the drive stands in `consts.rs`.

## Case run

- `link::cases::messages_of_every_length`: messages of 5, 300 and 66,000
  bytes come back whole through each length form, and the closing frame
  answers `ConnectionAborted`.
- `fuse::cases::a_drive_over_its_link`, run as root since it mounts: under
  the mount point a directory and a file come to be, four bytes splice into
  the file and back out of it through `copy_piped` of wasm-direct-core, a
  stat names its size, a stat of the removed name answers `NotFound`, both
  leave, and the unmount ends the drive with zero mounts left. Each file work
  of the case is an io_uring entry the kernel runs in its own worker, since
  the case and the drive share one runtime thread: a read or write entry of a
  FUSE file polls the file on the submitting thread first (`FUSE_POLL`), and
  the rename and the listing of the io_uring kind run on that thread, so the
  drive answers those to a user process of its own in the run of `Mount`.

## Review

A request shorter than its fields answers `EINVAL`, a name outside UTF-8
answers `EINVAL`, a node the drive has forgotten answers `ENOENT`, and a
request outside the set answers `ENOSYS`, after which the kernel asks it no
more (`FUSE_POLL` among them). A drive shares its runtime thread with no user
of its own files: a work of that thread that waits in the kernel on a file of
the drive keeps the drive from its answer. `FORGET`, `BATCH_FORGET` and `INTERRUPT` take no answer, as the kernel
reads them. The root node stays through every forget. A link whose
controller stops answers each later request with `EIO`, and the drive stays
mounted until its owner unmounts it.
