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
completion, each read and write submitted ahead of the completions before
it, and it answers the kernel.

## What it does

- `Link` holds one connection to a controller, upgraded to a WebSocket at
  `GET /v1/mount` (RFC 6455 clause 4.1). `Link::ask` sends one command as one
  binary message through `Link::send`, `WebSocketFrame` of wasm-direct-http,
  and reads the binary message that answers it into a cleared buffer through
  `Link::receive`, which appends that message to a buffer the caller keeps
  (the block drive keeps the C2H header of its NVMe host answer there and
  sends its command from behind that header), its length in 7, 16 or
  64 bits (RFC 6455 clause 5.2), its payload through the eDMA `recv` on first
  progress at most 1,048,592 bytes a read (the answer of a read of 1 MiB with
  its completion entry), so the answer grows by the bytes that arrive.
  `Link::forward(into, &mut answer)` takes the next message the same way,
  and when it carries bytes ahead of its completion entry, sends the bytes
  `answer` holds to the descriptor `into` through the eDMA `send_exact` and
  then those bytes through the eDMA splice `copy_piped` of wasm-direct-core,
  so they pass from the socket of the link to `into` inside the kernel, and
  appends only the completion entry to `answer`.
  `Link::splice(&mut buffer, start, from, count)` sends one message of the
  bytes of `buffer` from `start` on and the `count` bytes behind them on the
  descriptor `from`: its head in the room of `buffer` in front of `start`,
  so the head and those bytes leave in one eDMA `send_exact`, then the
  `count` bytes from `from` to the socket of the link inside the kernel
  through the eDMA splice `copy_piped` but their last 16, which the eDMA
  `recv_buf_exact` takes and the eDMA `send_exact` sends, so the last
  segment of the splice leaves with them; a room shorter than the head
  answers `InvalidInput`. Each link carries TCP_NODELAY on its socket, the
  option every socket the eDMA listen of wasm-direct-core accepts carries.
  The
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
  `INIT` takes the reads the kernel sends ahead (`FUSE_ASYNC_READ`), the
  writes it gathers in its page cache and writes back several at once
  (`FUSE_WRITEBACK_CACHE`) and requests of up to 256 pages
  (`FUSE_MAX_PAGES`, `FUSE_BIG_WRITES` with a `max_write` of 1 MiB), so a
  write of 1 MiB reaches the drive as one request and a read as two of the
  `max_read` below, where 128 KiB requests move 423 MB/s and 326 MB/s on
  the same disk. `INIT` also answers a readahead window (`max_readahead`)
  of 4 MiB, eight requests of that `max_read`, the window the mount writes
  to `read_ahead_kb` of the backing device ahead of `INIT`, since the
  kernel keeps the smaller of the two and offers 128 KiB
  (the drive reads 256 MiB in 0.243 s against 0.275 s and 2000 cold reads of
  4 KiB in 0.0117 s against 0.0129 s, by the median of three rounds in turn).
  `INIT` also answers 64 background requests and a congestion threshold
  of 48 (`max_background`, `congestion_threshold`), so two windows of
  eight `READ`s each stay in flight beneath the congestion where the
  kernel defaults of 12 and 9 end a window early and the connection
  drains to zero before the next one (793 MB/s against 654 MB/s by the
  median of ten rounds in turn over two measures).
  The drive sends a `WRITE` as one command and a `READ` of at most 128
  pages (`max_read` 524,288 of `OPTIONS`) as one command (`PART`), all of
  them ahead in one flight: a `READ` of at most eight pages (`INPLACE`)
  takes its answer as its reply in place (the `fuse_out_header` of 16 bytes
  over the completion entry of 16 bytes), and the reply of a larger one
  passes through a pipe of 1 MiB (`PIPE`, the default `pipe-max-size`, 256
  slots): its `fuse_out_header` through one eDMA write, the completion
  entry of its answer read and the data behind it spliced from the link
  into the pipe through `Link::pipe`, and the whole reply spliced into
  /dev/fuse in one eDMA splice (`fuse_dev_splice_write`), so the data
  reaches the kernel with one copy, and the far side answers each such
  `READ` through one eDMA splice `copy_piped` of the held file from its
  page cache to the socket (716 MB/s against 571 MB/s by the median of five
  rounds in turn). Each `READ` and
  `WRITE` goes ahead on the link once the drive reads it, the way an NVMe
  host keeps several submissions in flight; the link answers its commands
  in their order, so each answer reaches the request at the head of the
  flight, the answer of a `READ` becomes its reply in place (the
  `fuse_out_header` of 16 bytes over the completion entry of 16 bytes, the
  data behind it untouched, one copy of up to 1 MiB fewer: 0.587 of the disk
  read against 0.580 by the median of three rounds in turn, 821 MB/s against
  750 MB/s), the read of /dev/fuse and the receive of the link stay in flight
  across the turns of the loop, each reply leaves for /dev/fuse as one more
  work of the loop beside them and the receive of the next answer (0.554 of
  the disk read against 0.446 by the median of three rounds in turn, 785 MB/s
  against 687 MB/s, written at 484 MB/s against 453 MB/s), the mount gives
  the backing device of the drive the whole share of the dirty pages of the
  system (`max_ratio` 100 where FUSE names 1 under its strict limit, the
  device named by the newest line of `/proc/self/mountinfo` at the mount
  point, written through one eDMA write), so the writes the kernel gathers
  wait less on their writeback (written with fsync at 630 MB/s against
  541 MB/s, 0.590 of the disk read against 0.343, by the median of three
  rounds in turn), and every other
  request waits until the
  answers in flight are written, so a truncate or an fsync follows every
  write before it. A `WRITE` answers the kernel once its command leaves on
  the link, the way the far side answers it once its work starts; its answer
  comes back with no reply, and the first fault those answers name answers
  the next `FLUSH` or `FSYNC`, the requests that wait for every answer in
  flight (direct 4 KiB writes at 182 MB/s against 74 MB/s, written with
  fsync at 685 MB/s against 584 MB/s, by the median of three rounds in turn;
  the disk writes 4 KiB at 171 to 221 MB/s). The drive reads each request
  of /dev/fuse behind a room of 4,096 bytes (`ROOM`) of its buffer, and a
  `WRITE` leaves on the link from that buffer: its entry and its path go
  into the room in front of its data and the frame head of the link
  (`Link::send_in`) in front of them, so the data of a `WRITE` leaves
  through one eDMA send with zero copies of its own (written with fsync at
  847 MB/s against 653 MB/s, 0.69 of the disk write against 0.53, by the
  median of five rounds in turn). In the Ubuntu x86_64 VM, by
  the median of three rounds in turn, the drive on a worker of its own
  reads 256 MiB at 760 MB/s
  against 557 MB/s for one request per round trip on the runtime thread,
  and writes them with fsync at 500 MB/s against 337 MB/s.
  Each node of the kernel names the path its lookup found, and a rename moves
  every node below it. `OPENDIR` answers a handle; the first `READDIR` of a
  pass lists the directory once into the listing of that handle, every later
  one of the pass reads it, and `RELEASEDIR` drops it, so each entry neither
  added nor removed since the pass began answers once (readdir(3)); the
  answer decodes records while the listing holds bytes, so the end of a
  pass raises zero errors into the log of the controller. Each `READDIR`
  answers the name and the kind of each entry, and the kernel asks the
  attributes of an entry through its own `LOOKUP`, one `STAT` of the link:
  in the Ubuntu x86_64 VM ls -f of 2,000 files through the drive answers in
  21 to 27 ms and ls -l in 170 to 200 ms.
  `Fuse::unmount` aborts the session of the drive and detaches it
  (umount2(2) with `MNT_FORCE` and `MNT_DETACH`), so the pending read of
  /dev/fuse answers also while a process holds a file or its working
  directory there, and `serve` closes the device and the link.
  `Fuse::hand(hand)` serves the way `serve` does until `hand` completes,
  then asks the lookup of `.wasm-direct-fs-driver-hand` under its mount
  point as a future of the hand itself, so its read in flight takes a
  request at once, answers every request up to that lookup, so no work of
  the drive outlives the hand on any runtime and a drive on a worker ends
  with its worker, closes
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
- The os mod holds mount(2), umount2(2) and setsockopt(2) alone, each with
  its ground above
  it: wasm-direct-core holds zero mount works, the spawn of wasm-direct-core
  hands a child its three standard streams alone, and `mount -i -t fuse -o
  fd=3` beside a closed descriptor 3 answers status 32 on Linux.
  The eDMA connect of wasm-direct-core makes its socket with zero options;
  every splice entry of wasm-direct-core moves its bytes with SPLICE_F_MORE,
  so a splice that ends a message keeps its last segment in the socket: in
  the Ubuntu x86_64 VM, the far eDMA recv of the last 53,264 bytes of a
  splice answers 208,443 us after the splice that moved them in 9 us, and
  32 Writes of 1 MiB take 1,207,731 us; with TCP_NODELAY and the last 16
  bytes through one send behind the splice, and the far namespace taking the
  rest through a splice of its own, 1 MiB direct writes with fsync
  move at 1083 MB/s against 837 MB/s.
- Every value of the FUSE protocol and of the drive stands in `consts.rs`.

## Case run

- `link::cases::messages_of_every_length`: messages of 5, 300, 66,000 and
  2,500,000 bytes come back whole through each length form, the last across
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
