//! The external items of Linux that `Controller` must use.

use core::{ffi::c_char, mem::MaybeUninit};

use wasm_direct_core::{
    error::{Error, bail},
    result::Result,
};

use crate::space::Space;

// File metadata from the eDMA filesystem interface describes individual
// entries. fstatfs reads allocation counts on the already pinned filesystem.
pub(crate) fn space(fd: i32) -> Result<Space> {
    let mut status = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the caller holds fd open and status can hold the whole record.
    if unsafe { libc::fstatfs(fd, status.as_mut_ptr()) } != 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: fstatfs initialized the record when it returned zero.
    let status = unsafe { status.assume_init() };
    let unit = if status.f_frsize > 0 {
        status.f_frsize
    } else {
        status.f_bsize
    };
    let Ok(block_size) = u32::try_from(unit) else {
        bail!(InvalidData, "invalid allocation unit size {unit}");
    };
    Ok(Space {
        block_size,
        blocks: status.f_blocks,
        free: status.f_bfree.min(status.f_blocks),
        available: status.f_bavail.min(status.f_bfree).min(status.f_blocks),
        files: status.f_files,
        free_files: status.f_ffree.min(status.f_files),
    })
}

// 교시: "당연히 브라우저에서 '마운트'를 누르고 읽기/쓰기가 잘 작동되는지
// 검증해야 하며" and "반드시 사용해야만 하는 OS-의존성 외부 함수들, extern
// import 등은 모두 그 "반드시" 사용해야 하는 근거를, 특히 wasm-direct-core
// 로는 절대 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을 명확히 입증한
// 다음 src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야 한다."
//
// Ground: a mount writes a shorter file in place, as an editor saves one, so
// the `RESIZE` command sets the size of a file. wasm-direct-core offers no
// work that sets the size of a file: its builtins are clock, epipe, fs,
// fs_stream, pipe, process, process_pipe, socket, socket_stream, stdio and
// time, and its `FileOptions::truncate` opens a file at zero bytes alone. Its
// process route starts truncate(1) for each resize: 1,560 us a resize from
// 4 KiB to 2 KiB and back on this host against 1,453 us of an empty start, 20
// starts each, and 8,225 us to set a file of 64 MiB to 32 MiB, ten runs. Its
// file route reads the kept head into memory, opens the file with `O_TRUNC`
// and writes the head back: 96,974 us and 32 MiB of memory to set a file of
// 64 MiB to 32 MiB (two dd copies of 32 MiB from a warm cache, ten runs).
// ftruncate(2) answers the small resize in 28 us a call (strace -T, 20 calls)
// and the large one in 5,201 us (ten calls).
//
// Ground: a mount keeps the time of each file a copy names, as cp -a, rsync
// -a, gio copy and tar x set it, so the `TIMES` command sets the modification
// time of a file. wasm-direct-core offers no work that sets a time: its
// builtins are clock, epipe, fs, fs_stream, pipe, process, process_pipe,
// socket, socket_stream, stdio and time, and its file route sets the time of
// its own write alone. Its process route starts touch(1) for each time: 1,315
// us a start on this host against 1,120 us of an empty start, 20 starts
// each. utimensat(2) answers in 14 us a call (the utimensat(2) of touch under
// strace -T, 20 calls), and with `AT_SYMLINK_NOFOLLOW` it sets the time of a
// symbolic link itself, as tar x asks, where an open through wasm-direct-core
// reaches the target of the link.
//
// Ground: a mount gives a file the second name ln and tar x ask, so the `LINK`
// command links a file. wasm-direct-core offers no work that links a file
// (its `builtins::fs` holds flock, fsync, mkdir, open_file,
// open_file_with_statx, read_link, rmdir, rename, statx and unlink), and its
// file route copies the bytes into a second file of its own. Its process
// route starts ln(1) for each link: 2,021 us a start on this host against
// 1,821 us of an empty start, 20 starts each. link(2) answers in 31 us a call
// (the linkat(2) of ln under strace -T, 20 calls).
//
// Ground: a mount makes the symbolic link ln -s and tar x ask, so the
// `SYMLINK` command makes a link. wasm-direct-core offers no work that makes a
// symbolic link (its `builtins::fs` holds flock, fsync, mkdir, open_file,
// open_file_with_statx, read_link, rmdir, rename, statx and unlink, and its
// `read_link` reads a link and makes none). Its process route starts ln -s
// for each link: 1,968 us a start on this host against 1,908 us of an empty
// start, 20 starts each. symlink(2) answers in 81 us a call (the symlinkat(2)
// of ln under strace -T, 20 calls).
//
// Ground: a mount makes the FIFO mkfifo and tar x ask, so the `NODE` command
// makes a FIFO. wasm-direct-core offers no work that makes a FIFO (its
// `builtins::fs` holds flock, fsync, mkdir, open_file, open_file_with_statx,
// read_link, rmdir, rename, statx and unlink, and its `bind_unix` makes a
// socket file, the route of the socket kind of `NODE`). Its process route
// starts mkfifo(1) for each FIFO: 2,266 us a start on this host against 1,793
// us of an empty start, 20 starts each. mknod(2) answers in 38 us a call (the
// mknodat(2) of mkfifo under strace -T, 20 calls).
//
// Ground: a drive of the root service makes each entry a user asks, and the
// entry stays that user's at its own path, so the `CREATE`, `DIRECTORY`,
// `NODE` and `SYMLINK` commands give it the owner and the rights of the user
// who made it, and each lands on the very entry the controller made through
// the descriptor it holds, since the parent directory is that user's own: a
// chown through a path lets a user swap the entry for a symbolic link between
// the owner and the rights, which hands the rights to the link target, or for
// a hard link before the owner, which hands the target file to the user.
// wasm-direct-core offers no work that sets an owner or rights, nor one that
// opens a FIFO without a writer or a symbolic link or a socket itself for its
// descriptor (its `builtins::fs` holds flock, fsync, mkdir, open_file,
// open_file_with_statx, read_link, rmdir, rename, statx and unlink, and
// `FileOptions` names no `O_NONBLOCK` or `O_PATH`; the file of a create and a
// directory open through its `open` work under `exclusive` and `no_follow`),
// and
// the mode its `mkdir` and its opens take passes through the umask of the
// process, 077 under the unit, so a directory the user h made through a drive
// of the root service stood closed to h at its own path. Its process route
// starts chown -h and chmod for each entry: 1,543 us and 1,293 us a start on
// this host against 1,284 us of an empty start, 20 starts each. open(2) with
// `O_NOFOLLOW`, fchown(2), fchmod(2) and fchownat(2) answer the descriptor and
// its owner and rights in 17 to 31 us a call (strace -T, 20 calls each).
//
// Ground: `O_NOFOLLOW` stops a symbolic link a user swaps in for the entry and
// never a hard link, so under fs.protected_hardlinks=0 a hard link to a file
// of root put in place of the entry would take the owner of the user; each
// own path reads the record of the descriptor it holds and gives the owner
// only to the kind the command made with one link. wasm-direct-core offers no
// work that reads the record of a held descriptor or a link count: its
// `FileMetadata` holds the mode, the modification time and the size alone,
// and its `statx` and `open_file_with_statx` works name a path, which opens
// the entry again by its name a user can swap. Its process route starts
// stat(1) for each check: 1,558 us a start on this host against
// 1,494 us of an empty start, 20 starts each. statx(2) with
// `AT_EMPTY_PATH` answers the kind and the link count of the descriptor in
// 11 us a call (strace -T, 20 calls).
//
// Ground: a drive of the root service answers each attribute with the owner,
// the group and the mode of its volume entry, so the kernel checks each
// request of a user against them under `default_permissions`, and the
// `STAT` and `LIST` records carry that owner. wasm-direct-core offers no work
// that reads the owner of an entry: its `FileMetadata` holds the mode, the
// modification time and the size alone. Its process route starts stat(1) for
// each entry: 1,558 us a start on this host against 1,494 us of an empty
// start, 20 starts each. statx(2) of the path with `AT_SYMLINK_NOFOLLOW` and
// `STATX_UID | STATX_GID`, the very call of stat -c %u:%g, answers in 13.7 us
// a call (strace -T, 20 calls).
//
// Ground: a user swaps a parent directory of a command path for a symbolic
// link after the drive looks the path up, so a `CREATE`, `DIRECTORY`, `NODE`,
// `SYMLINK`, `LINK` or `REMOVE` command of a drive of the root service that
// resolves the whole path again makes or removes an entry beyond the drive (a
// file in /etc owned by the user, an unlink of a file of root). The controller
// opens each parent directory of the volume link-free, from the root down,
// with `O_NOFOLLOW`, and runs every command on the entry beneath the
// descriptor of its parent through the `/proc/self/fd` entry of that
// descriptor, so a symbolic link a user swaps in for a component answers
// `ELOOP` in place of its target. wasm-direct-core offers no work that opens
// an entry relative to a held directory or that resolves a path refusing
// symbolic links in its parents: its `builtins::fs` works name a path, which
// the kernel resolves from the working directory following every symbolic
// link of its parents, its `FileOptions::no_follow` stops a link in the last
// component alone, and `FileOptions` names no `O_PATH`. openat(2) answers the
// descriptor of
// a component in the class of open(2), 16.2 us a call (the openat(2) of a
// four-deep path walk on this host under strace -T, five walks).
unsafe extern "C" {
    /// Sets the rights of the file of the descriptor `fd` to the rights of
    /// `mode`, or answers -1 on a failure (fchmod(2)).
    pub(crate) unsafe fn fchmod(fd: i32, mode: u32) -> i32;

    /// Sets the rights of the entry `path` from the directory `fd` under
    /// `flags` to the rights of `mode`, or answers -1 on a failure
    /// (fchmodat(2)); the `/proc` entry of a `O_PATH` descriptor names the
    /// pinned inode of a socket, which fchmod(2) of a bound descriptor cannot
    /// reach.
    pub(crate) unsafe fn fchmodat(
        fd: i32,
        path: *const c_char,
        mode: u32,
        flags: i32,
    ) -> i32;

    /// Gives the file of the descriptor `fd` the user `owner` and the group
    /// `group`, each `u32::MAX` left as it stands, or answers -1 on a failure
    /// (fchown(2)).
    pub(crate) unsafe fn fchown(fd: i32, owner: u32, group: u32) -> i32;

    /// Gives the entry of the empty path `path` from the descriptor `fd`
    /// under `flags` the user `owner` and the group `group`, each `u32::MAX`
    /// left as it stands, or answers -1 on a failure (fchownat(2)); a
    /// symbolic link opened `O_PATH` takes its own owner through
    /// `AT_EMPTY_PATH`.
    pub(crate) unsafe fn fchownat(
        fd: i32,
        path: *const c_char,
        owner: u32,
        group: u32,
        flags: i32,
    ) -> i32;

    /// Sets the size of the file of the descriptor `fd` to `length` bytes,
    /// or answers -1 on a failure (ftruncate(2)).
    pub(crate) unsafe fn ftruncate(fd: i32, length: i64) -> i32;

    /// Gives the file at `path` the second name `target`, or answers -1 on
    /// a failure (link(2)).
    pub(crate) unsafe fn link(
        path: *const c_char,
        target: *const c_char,
    ) -> i32;

    /// Makes the special file `path` of `mode` and the device `dev`, or
    /// answers -1 on a failure (mknod(2)).
    pub(crate) unsafe fn mknod(path: *const c_char, mode: u32, dev: u64)
    -> i32;

    /// Opens the entry `path` itself with `flags`, which name `O_NOFOLLOW`,
    /// and answers its descriptor, or -1 on a failure (open(2)): the FIFO
    /// under `O_NONBLOCK`, the symbolic link and the socket under `O_PATH`,
    /// and the start of a link-free walk.
    pub(crate) unsafe fn open(path: *const c_char, flags: i32, ...) -> i32;

    /// Opens the entry `path` from the directory `dirfd` with `flags`, which
    /// name `O_NOFOLLOW`, and answers its descriptor, or -1 on a failure
    /// (openat(2)). A link-free
    /// walk of the parents of a command path opens each component from the
    /// descriptor of the one before it, so a symbolic link a user swaps in
    /// answers `ELOOP` in place of its target.
    pub(crate) unsafe fn openat(
        dirfd: i32,
        path: *const c_char,
        flags: i32,
        ...
    ) -> i32;

    /// Writes the record of the entry `path` from the directory `dirfd`
    /// under `flags` with the fields of `mask` to `stat`, or answers -1 on a
    /// failure (statx(2)); the empty path under `AT_EMPTY_PATH` names the
    /// entry of `dirfd` itself.
    pub(crate) unsafe fn statx(
        dirfd: i32,
        path: *const c_char,
        flags: i32,
        mask: u32,
        stat: *mut Stat,
    ) -> i32;

    /// Makes the symbolic link `path` to `target`, or answers -1 on a
    /// failure (symlink(2)).
    pub(crate) unsafe fn symlink(
        target: *const c_char,
        path: *const c_char,
    ) -> i32;

    /// Sets the access and the modification time of `path` from the
    /// directory `dirfd` to the two `timespec` of `times` under `flags`, or
    /// answers -1 on a failure (utimensat(2)).
    pub(crate) unsafe fn utimensat(
        dirfd: i32,
        path: *const c_char,
        times: *const [[i64; 2]; 2],
        flags: i32,
    ) -> i32;
}

/// The record statx(2) writes (`struct statx`): its kind and rights and its
/// link count, which `Controller` reads, among the 256 bytes of the record.
#[repr(C)]
pub(crate) struct Stat {
    _mask: u32,
    _blksize: u32,
    _attributes: u64,
    /// The names of the entry (`stx_nlink`).
    pub(crate) nlink: u32,
    /// The user of the entry (`stx_uid`).
    pub(crate) uid: u32,
    /// The group of the entry (`stx_gid`).
    pub(crate) gid: u32,
    /// The kind and the rights of the entry (`stx_mode`).
    pub(crate) mode: u16,
    _spare: u16,
    _rest: [u64; 28],
}
