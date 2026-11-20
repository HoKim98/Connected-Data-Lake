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
  binary message through `Link::send`, `WebSocketFrame` of wasm-direct-http,
  and reads the binary message that answers it into a cleared buffer through
  `Link::receive`, which appends that message to a buffer the caller keeps
  (the block drive keeps the C2H header of its NVMe host answer there and
  sends its command from behind that header), its length in 7, 16 or
  64 bits (RFC 6455 clause 5.2), its payload through the eDMA `recv` on first
  progress at most 131,072 bytes a read, so the answer grows by the bytes that
  arrive. The
  closing frame of a stopping controller answers
  `ConnectionAborted`, and so does a payload cut short by the end of the
  connection. `Link::open_at(address, route)` opens the WebSocket at
  `route`, such as `/v1/namespace?resource=<UUID>` of NVMe-over-WebSocket,
  and `Link::open` opens it at `/v1/mount` of FS-over-WebSocket through it;
  a route without its leading slash or with a byte outside visible ASCII
  answers `InvalidInput` ahead of the connect, so every header of the
  request stays the one the link writes. Each open reads the first 12
  bytes of the answer, the
  version and the status of its status line (RFC 9112 clause 4), and the
  rest of the 101 only after `HTTP/1.1 101`, so a controller that keeps its
  connection after a 404 answers `InvalidData` at once. A handshake that
  fails after the connect answers once
  the connection closes. `Link::close` sends the closing frame that
  `WebSocketHandle::close` of wasm-direct-http sends (RFC 6455 clause
  5.5.1), reads the closing answer of the controller, and closes the
  connection, so the controller ends the mount on that frame and its log
  stays free of a read past the end of the connection.
- `Fuse` is the drive on Linux. `Fuse::mount` opens /dev/fuse through the
  eDMA open of wasm-direct-core and mounts the resource at a directory as the
  file system `fuse.data-pond` with `allow_other`, so every user of the
  machine reaches it with every right, its `user_id` and `group_id` the owner
  its caller names, whose `fusermount3 -u` unmounts it. A mount the kernel
  declines answers after the device and the link close. `Fuse::serve` reads
  each request of the kernel through one eDMA read of /dev/fuse and answers
  it through one eDMA write: `LOOKUP`, `GETATTR` and `SETATTR` through `STAT`
  (and `RESIZE` for a new size, `TIMES` for a new modification time,
  `OWNER` for a new user or group and `MODE` for new rights, so chmod and
  chown land on the volume entry and
  touch, cp -a, rsync -a, gio copy and tar keep their times, a symbolic link
  its own time), `LINK` through `LINK`, `SYMLINK` through `SYMLINK` and
  `READLINK` through `READLINK`, so ln -s, readlink and tar x make and read
  their links (a target beyond 4,095 bytes answering its first bytes, as
  readlink(2) fills its buffer) and `STAT` answers each link itself, `MKNOD` through `NODE`,
  so mkfifo, tar x and the bind of a server make their FIFOs and sockets, every
  attribute naming every permission bit, so each user runs each file and a
  chmod reads every right, `MKDIR` through `DIRECTORY`, `CREATE` (each of
  `MKDIR`, `MKNOD`, `CREATE` and `SYMLINK` names the user and the group of
  its request as the owner of its entry, and each of the first three the
  mode of its request as the rights, so an entry a user makes through a
  drive of the root service stands that user's own at its path),
  `UNLINK` and `RMDIR` through `REMOVE`, `RENAME`, `READ`, `WRITE`, `READDIR`
  through `LIST`, `FSYNC` through `FLUSH`, and `INIT`, `OPEN`, `OPENDIR`,
  `STATFS`, `ACCESS`, `FLUSH`, `RELEASE` and `RELEASEDIR` within the drive.
  Each node of the kernel names the path its lookup found, and a rename moves
  every node below it. `OPENDIR` answers a handle; the first `READDIR` of a
  pass lists the directory once into the listing of that handle, every later
  one of the pass reads it, and `RELEASEDIR` drops it, so each entry neither
  added nor removed since the pass began answers once (readdir(3)); the
  answer decodes records while the listing holds bytes, so the end of a
  pass raises zero errors into the log of the controller.
  `Fuse::unmount` aborts the session of the drive and detaches it
  (umount2(2) with `MNT_FORCE` and `MNT_DETACH`), so the pending read of
  /dev/fuse answers also while a process holds a file or its working
  directory there, and `serve` closes the device and the link.
  `Fuse::hand(hand)` serves the way `serve` does until `hand` completes,
  then asks the lookup of `.wasm-direct-fs-driver-hand` under its mount
  point in a work of its own through `spawn_local` of wasm-direct-core, so
  its read in flight takes a request at once, answers that request, closes
  the link and answers the open device beside the JSON of its mount point
  and nodes (the serde JSON of wasm-direct-core), with zero requests read
  and unanswered; `Fuse::adopt(device, state, link)` serves that device in
  the owner that follows through its own link, the kernel holding every
  request that came between the two owners in its queue, so a drive passes
  to the release that follows with zero unmount, the zero-downtime update
  order of the controller.
- `WinFsp` is the drive on Windows, the Windows twin of `Fuse`: the volume
  of the disk device of the WinFsp kernel driver. `WinFsp::open` names the
  device of the newest side-by-side install (`WinFsp.Disk+<identity>`, the
  largest `sxs.<identity>` directory of the install) and the version 1
  `FSP_FSCTL_VOLUME_PARAMS` of the volume, 504 bytes, each byte one
  private-use character `0xF000 | byte` of the volume name, the way the
  WinFsp library names it, and opens it through the eDMA open of
  wasm-direct-core read-only, as every user of the machine opens that
  device, so zero code of the WinFsp library enters the process; it then
  reads the name the driver gave the volume (`\Device\Volume{<GUID>}`)
  through one `device_control` work of wasm-direct-core
  (`FSP_FSCTL_VOLUME_NAME`) on that handle and tells the driver the volume
  takes requests through one transact of zero answers and zero requests,
  the `Transact0` of the WinFsp library, ahead of which the driver answers
  every create with `STATUS_CANCELLED`. `WinFsp::mount` names the drive
  `X:` of the volume for the logon session of the controller user through
  DefineDosDeviceW, the one os item of the crate on Windows, since the mount
  manager route of the driver (`FSP_FSCTL_MOUNTMGR`) answers
  `PermissionDenied` to an administrator; `WinFsp::transact` hands the
  driver the answers of the last requests and reads the next ones
  (`FSP_FSCTL_TRANSACT`) through one `device_control` work on the completion
  port, the way the WinFsp library transacts; the driver holds the calling
  thread inside each transact until a request comes, through
  `FSP_FSCTL_TRANSACT`, `FSP_FSCTL_TRANSACT_BATCH` and `FSP_IOCTL_TRANSACT`
  alike (in DataPond-VM a 10 ms timer of the same runtime ticks 12 times in
  each 200 ms beside them and once in each of their transacts of one
  second), so the owner of a volume runs on a thread of its own, a worker of `PoolBuilder` of
  wasm-direct-core, and `WinFsp::stop` stops the requests of its volume
  (`FSP_FSCTL_STOP`) from the thread of the controller through the
  descriptor `WinFsp::volume` names, so the transact the driver holds ends
  with an error and the owner closes the volume; the volume stands while its handle stays
  open and `WinFsp::close` removes the drive, stops its requests
  (`FSP_FSCTL_STOP`) as the WinFsp library stops its dispatcher, and ends
  it. `WinFsp::serve` answers each request of the volume, each file work
  under the drive one FS-over-WebSocket command of its `Link`, the way
  `Fuse` asks it, and hands the answers of the requests of one transact
  back with the next transact, the way the dispatcher of the WinFsp library
  answers them: a create opens or makes its file by its disposition
  (`STAT`, then `CREATE` or `DIRECTORY`), the directory of its name for the
  target of a rename, with every right it asks (every right for
  `MAXIMUM_ALLOWED`, as that library grants on a volume without security)
  beside the rights granted ahead of the file system
  and the cache of the driver off, so each read and write of a user reaches
  the controller as one command; a read fills and a write takes the bytes at
  the address the driver maps into the process for the request (`READ`,
  `WRITE`, a write at `-1` at the end of its file); the information of a
  file comes from `STAT`, its time of last write goes through `TIMES`, its
  size through `RESIZE`, its new name through `RENAME`, its removal through
  `REMOVE` at its cleanup, and a listing writes one `FSP_FSCTL_DIR_INFO` per
  entry of one `LIST` after the entry its marker names, then the end of the
  listing, as `FspFileSystemAddDirInfo` adds them; a request of any other
  kind answers the `STATUS_INVALID_DEVICE_REQUEST` that library answers for
  a kind without its operation. The stop of the volume ends the transact the
  driver holds, and `serve` closes the volume and the link.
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

- `link::cases::messages_of_every_length`: messages of 5, 300, 66,000 and
  300,000 bytes come back whole through each length form, the last across
  three reads of `CHUNK`, and the closing frame
  answers `ConnectionAborted`.
- `link::cases::answers_outside_a_mount`: a 404 on a connection the
  controller keeps answers `InvalidData`, and a final binary head of ten
  bytes that carries three before the end of the connection answers
  `ConnectionAborted`.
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
- `fuse::cases::a_drive_handed_to_another_owner`, run as root: a directory
  comes to be under the mount point, `hand` answers the device and the
  state once it answered the request its own lookup woke, `adopt` serves
  that device through a second link, a directory inside the first comes to
  be at the resource through the node the kernel kept, both leave, and the
  unmount ends the drive with zero mounts left.
- `winfsp::cases::volume_of_the_disk_device`, run in DataPond-VM: the
  parameters name their size first and the serial and the name of the file
  system at their offsets, and a volume of the disk device of WinFsp 2.1
  opens through the eDMA open, answers its name `\Device\Volume{...}`
  through `device_control`, takes the drive `P:` and closes, which removes
  the drive.
- `winfsp::cases::first_request_of_the_drive`, run in DataPond-VM: icacls
  opens the root `P:\` of the drive from a process of its own started
  through the eDMA spawn, the first transact of the volume reads that open
  as one create request (`FspFsctlTransactCreateKind`) of the file name
  `\`, and the answer of the next transact ends it with
  `STATUS_OBJECT_NAME_NOT_FOUND`, so icacls ends with its error and the
  volume closes; both cases pass in 0.05 s.
- `mount::cases::a_drive_over_its_link` of `crates/wasm-direct-controller`,
  run in DataPond-VM, the case of `WinFsp::serve`: the volume owner, a worker
  of `PoolBuilder` of wasm-direct-core, serves the volume of `P:` over its
  `Link` to `Mount` on the thread of the controller, `cmd.exe` prints
  `a` for `dir /b P:\*` and `pond` for `type P:\a`, each through the creates,
  the information, the listing and the read of the drive, copies `a` to `b`
  (`copy`), renames `b` to `c` (`ren`), makes and removes `d` (`mkdir`,
  `rd`), deletes `c` (`del`) and lists `a` alone again, each through the
  writes, the sets of information and the cleanups of the drive, and the
  stop of the volume from a third thread ends the drive, its link and the
  mount, the eight commands in 0.54 s. Each name the driver hands ends with its terminating zero, which
  the drive leaves out of the path, and each open keeps the rights granted
  ahead of the file system (`GrantedAccess` of the create) beside the rights
  it asks, since an open of `dir` asks zero rights of its own.

## Review

A request shorter than its fields answers `EINVAL`, a name outside UTF-8
answers `EINVAL`, a node the drive has forgotten answers `ENOENT`, and each
request beside the commands of the drive answers `ENOSYS` through the errno
const `ENOSYS`, the answer of fuse(4) that hands its work to the kernel,
after which the kernel asks it no more. On Linux 7.0 thirteen requests reach
a drive that way, each shown under a program that asks it: `POLL` answers
every file ready (socat reads the file), `LSEEK` seeks through the size
(xfs_io `seek -d`), `COPY_FILE_RANGE` and its 64-bit form copy through `READ`
and `WRITE` (xfs_io `copy_range`), `RENAME2` of `RENAME_NOREPLACE` and
`RENAME_EXCHANGE` reaches its caller as `EINVAL` and mv renames through
`RENAME`, so a plain rename never stands in for a swap or for a rename that
keeps its target, `STATX` reads through `GETATTR` (stat), and `FALLOCATE`,
`SETXATTR`, `GETXATTR`, `LISTXATTR`, `REMOVEXATTR`, `IOCTL` and `TMPFILE`
answer the `EOPNOTSUPP` or `ENOTTY` of a file system without them
(fallocate, setfattr, getfattr, lsattr, chattr, xfs_io `-T`), the answer
posix_fallocate, vim, sed, cp and gio take, so their works pass on a drive;
syncfs(2) and flock(2) take their work in the kernel with zero requests. One
arm serves them all, since the 64-bit `COPY_FILE_RANGE` and `STATX` reached
the drive from later kernels the way any later request comes. A drive shares its runtime thread with no user
of its own files: a work of that thread that waits in the kernel on a file of
the drive keeps the drive from its answer. `FORGET`, `BATCH_FORGET` and `INTERRUPT` take no answer, as the kernel
reads them. The root node stays through every forget. A link whose
controller stops answers each later request with `EIO`, and the drive stays
mounted until its owner unmounts it.
