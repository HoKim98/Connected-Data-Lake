//! The external items of macOS that `Controller` must use.

use core::{ffi::c_char, mem::MaybeUninit};

use wasm_direct_core::{error::Error, result::Result};

use crate::space::Space;

// The eDMA entry metadata carries no filesystem space. fstatfs reads the
// filesystem of the pinned directory in one call.
pub(crate) fn space(fd: i32) -> Result<Space> {
    let mut status = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the caller holds fd open and status can hold the whole record.
    if unsafe { libc::fstatfs(fd, status.as_mut_ptr()) } != 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: fstatfs initialized the record when it returned zero.
    let status = unsafe { status.assume_init() };
    let volume_free = volume_used(fd)
        .filter(|_| status.f_bsize != 0)
        .and_then(|used| status.f_blocks.checked_sub(used.div_ceil(u64::from(status.f_bsize))));
    let (free, available) = match volume_free {
        // Finder subtracts available blocks from total blocks to show usage.
        // Both counts must use the selected APFS volume's accounting.
        Some(free) => (free, free),
        None => {
            let free = status.f_bfree.min(status.f_blocks);
            (free, status.f_bavail.min(free))
        }
    };
    Ok(Space {
        block_size: status.f_bsize,
        blocks: status.f_blocks,
        free,
        available,
        files: status.f_files,
        free_files: status.f_ffree.min(status.f_files),
    })
}

/// APFS shares free blocks between volumes. Read the selected volume's used
/// bytes like macOS df so mounted clients can display per-volume usage.
fn volume_used(fd: i32) -> Option<u64> {
    #[repr(C, packed(4))]
    struct VolumeUsage {
        len: u32,
        used: u64,
    }

    // SAFETY: all fields of attrlist are integers and zero is valid.
    let mut attrs: libc::attrlist = unsafe { core::mem::zeroed() };
    attrs.bitmapcount = libc::ATTR_BIT_MAP_COUNT;
    attrs.volattr = libc::ATTR_VOL_INFO | libc::ATTR_VOL_SPACEUSED;
    let mut usage = VolumeUsage { len: 0, used: 0 };
    let size = core::mem::size_of::<VolumeUsage>();
    // SAFETY: fd is held open, and the only returned attribute is one u64
    // immediately after the buffer's four-byte length field.
    let result = unsafe {
        libc::fgetattrlist(
            fd,
            (&mut attrs as *mut libc::attrlist).cast(),
            (&mut usage as *mut VolumeUsage).cast(),
            size,
            0,
        )
    };
    (result == 0 && usage.len as usize >= size).then_some(usage.used)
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
// process route starts /usr/bin/truncate for each resize: 5,000 us a resize
// from 4 KiB to 2 KiB and back in Datas-iMac.local against 4,500 us of an
// empty start (/usr/bin/true), 20 starts each. Its file route reads the kept
// head into memory, opens the file with `O_TRUNC` and writes the head back:
// 134,000 us and 32 MiB of memory to set a file of 64 MiB to 32 MiB (two dd
// copies of 32 MiB, ten runs, beyond the 68,000 us of the fill alone).
// ftruncate(2) answers the small resize of the `controller` case in 211 to
// 272 us a call with the tracing of dtruss -e inside the figure.
//
// Ground: a mount keeps the time of each file a copy names, as cp -a, rsync
// -a, gio copy and tar x set it, so the `TIMES` command sets the modification
// time of a file. wasm-direct-core offers no work that sets a time: its
// builtins are clock, epipe, fs, fs_stream, pipe, process, process_pipe,
// socket, socket_stream, stdio and time, and its file route sets the time of
// its own write alone. Its process route starts /usr/bin/touch for each time:
// 6,183 us a start in Datas-iMac.local against 5,445 us of an empty start
// (/usr/bin/true), 200 starts each with one ssh inside each figure.
// The `controller` case, its commands with two calls of utimensat(2) among
// them, finishes within 10 ms in Datas-iMac.local (0.00 s as the harness
// prints it), three runs; with `AT_SYMLINK_NOFOLLOW` utimensat(2) sets the
// time of a symbolic link itself, as tar x asks, where an open through
// wasm-direct-core reaches the target of the link.
//
// Ground: a mount gives a file the second name ln and tar x ask, so the `LINK`
// command links a file. wasm-direct-core offers no work that links a file
// (its `builtins::fs` holds flock, fsync, mkdir, open_file,
// open_file_with_statx, read_link, rmdir, rename, statx and unlink), and its
// file route copies the bytes into a second file of its own. Its process
// route starts /bin/ln for each link: 13,356 us a start in Datas-iMac.local
// against 12,301 us of an empty start (/usr/bin/true), 200 starts each with
// one ssh inside each figure.
//
// Ground: a mount makes the symbolic link ln -s and tar x ask, so the
// `SYMLINK` command makes a link. wasm-direct-core offers no work that makes a
// symbolic link (its `read_link` reads a link and makes none). Its process
// route starts /bin/ln -s for each link: 12,200 us a start in
// Datas-iMac.local against 11,369 us of an empty start (/usr/bin/true), 200
// starts each with one ssh inside each figure.
//
// Ground: a mount makes the FIFO mkfifo and tar x ask, so the `NODE` command
// makes a FIFO. wasm-direct-core offers no work that makes a FIFO (its
// `builtins::fs` holds flock, fsync, mkdir, open_file, open_file_with_statx,
// read_link, rmdir, rename, statx and unlink, and its `bind_unix` makes a
// socket file, the route of the socket kind of `NODE`). Its process route
// starts /usr/bin/mkfifo for each FIFO: 12,930 us a start in
// Datas-iMac.local against 12,291 us of an empty start (/usr/bin/true), 200
// starts each with one ssh inside each figure. mknod(2) of a FIFO takes the
// mkfifo path of the kernel of macOS for every user.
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
// opens a FIFO without a writer or a symbolic link itself for its descriptor
// (its `builtins::fs` holds flock, fsync, mkdir, open_file,
// open_file_with_statx, read_link, rmdir, rename, statx and unlink, and
// `FileOptions` names no `O_NONBLOCK` or `O_SYMLINK`; the file of a create and
// a directory open through its `open` work under `exclusive` and
// `no_follow`), and
// the mode its `mkdir` and its opens take passes through the umask of the
// process. Its process route starts /usr/sbin/chown -h and /bin/chmod for
// each entry: 10,002 us and 6,304 us a start in Datas-iMac.local against
// 6,253 us of an empty start (/usr/bin/true), 200 starts each with one ssh
// inside each figure. open(2) with `O_NOFOLLOW`, fchown(2) and fchmod(2)
// answer the descriptor and its owner and rights, the owner of a symbolic
// link through an `O_SYMLINK` open.
//
// Ground: `O_NOFOLLOW` and `O_SYMLINK` stop a symbolic link a user swaps in
// for the entry and never a hard link, and macOS keeps no protected_hardlinks,
// so a hard link to a file of root put in place of the entry would take the
// owner of the user; each own path reads the record of the descriptor it
// holds and gives the owner only to the kind the command made with one link.
// wasm-direct-core offers no work that reads the record of a held descriptor
// or a link count: its `FileMetadata` holds the mode, the modification time
// and the size alone, and its `statx` and `open_file_with_statx` works name a
// path, which opens the entry again by its name a user can swap. Its process
// route starts /usr/bin/stat -f %l for each check: 7,144 us a start in
// Datas-iMac.local against 6,379 us of an empty start (/usr/bin/true), 200
// starts each with one ssh inside each figure. fstat(2) answers the kind and
// the link count of the descriptor it holds. macOS opens no descriptor of a
// socket file, so a socket keeps the owner and the rights its bind gives it,
// and no owner or rights call names a path.
//
// Ground: the `STAT` and `LIST` records carry the owner and the group of each
// entry, which a drive answers in each attribute. wasm-direct-core offers no
// work that reads the owner of an entry: its `FileMetadata` holds the mode,
// the modification time and the size alone. Its process route starts
// /usr/bin/stat for each entry: 7,144 us a start in Datas-iMac.local against
// 6,379 us of an empty start, 200 starts each with one ssh inside each
// figure. fstatat(2) with `AT_SYMLINK_NOFOLLOW` answers the owner of the
// entry itself in one call.
//
// Ground: each command of a drive of the root service resolves the parent
// directories of its path free of symbolic links, since a user who swaps a
// parent directory of a command path for a link after the drive looks the
// path up would make the controller act beyond the drive. wasm-direct-core
// offers no work that opens a path refusing a link at every component, nor a
// path that resolves beneath a held descriptor: `FileOptions::no_follow`
// names `O_NOFOLLOW`, which stops a link at the last component alone, and
// each of its works names a whole path, so a walk through them opens each
// prefix again from its start, which a user can swap between two opens.
// open(2) under `O_NOFOLLOW_ANY` answers `ELOOP` for a link at any component
// of the prefix in one call, fstat(2) of its descriptor answers the device
// and the inode of that directory, and the volfs path
// `/.vol/<device>/<inode>/<name>` hands each eDMA work of wasm-direct-core the
// entry beneath that very directory (create, write, read, list, directory,
// FIFO, symbolic link, link, rename and remove each answer through it in
// Datas-iMac.local on macOS 15.8.2): 5.13 us an open in Datas-iMac.local
// under dtruss -e, the 31 walk opens of the `controller` commands case.
unsafe extern "C" {
    /// Sets the rights of the file of the descriptor `fd` to the rights of
    /// `mode`, or answers -1 on a failure (fchmod(2)).
    pub(crate) unsafe fn fchmod(fd: i32, mode: u16) -> i32;

    /// Gives the file of the descriptor `fd` the user `owner` and the group
    /// `group`, each `u32::MAX` left as it stands, or answers -1 on a failure
    /// (fchown(2)); a symbolic link opened `O_SYMLINK` takes its own owner.
    pub(crate) unsafe fn fchown(fd: i32, owner: u32, group: u32) -> i32;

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
    pub(crate) unsafe fn mknod(path: *const c_char, mode: u16, dev: i32)
    -> i32;

    /// Opens the entry `path` itself with `flags`, which name `O_NOFOLLOW` or
    /// `O_SYMLINK`, and answers its descriptor, or -1 on a failure (open(2)):
    /// the FIFO under `O_NONBLOCK` and the symbolic link under `O_SYMLINK`.
    pub(crate) unsafe fn open(path: *const c_char, flags: i32, ...) -> i32;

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

cfg_select! {
    target_arch = "x86_64" => {
        unsafe extern "C" {
            /// Writes the record of the entry of the descriptor `fd` to
            /// `stat`, or answers -1 on a failure (fstat(2) of the 64-bit
            /// inode record, the one symbol of x86_64 that writes it).
            #[link_name = "fstat$INODE64"]
            pub(crate) unsafe fn fstat(fd: i32, stat: *mut Stat) -> i32;

            /// Writes the record of the entry `path` from the directory `fd`
            /// under `flags` to `stat`, or answers -1 on a failure
            /// (fstatat(2) of the 64-bit inode record).
            #[link_name = "fstatat$INODE64"]
            pub(crate) unsafe fn fstatat(
                fd: i32,
                path: *const c_char,
                stat: *mut Stat,
                flags: i32,
            ) -> i32;
        }
    }
    _ => {
        unsafe extern "C" {
            /// Writes the record of the entry of the descriptor `fd` to
            /// `stat`, or answers -1 on a failure (fstat(2)).
            pub(crate) unsafe fn fstat(fd: i32, stat: *mut Stat) -> i32;

            /// Writes the record of the entry `path` from the directory `fd`
            /// under `flags` to `stat`, or answers -1 on a failure
            /// (fstatat(2)).
            pub(crate) unsafe fn fstatat(
                fd: i32,
                path: *const c_char,
                stat: *mut Stat,
                flags: i32,
            ) -> i32;
        }
    }
}

/// The record fstat(2) writes (`struct stat` of the 64-bit inode): its
/// device, kind and rights, link count and inode, which `Controller` reads,
/// among the 144 bytes of the record.
#[repr(C)]
pub(crate) struct Stat {
    /// The device of the volume of the entry (`st_dev`).
    pub(crate) dev: i32,
    /// The kind and the rights of the entry (`st_mode`).
    pub(crate) mode: u16,
    /// The names of the entry (`st_nlink`).
    pub(crate) nlink: u16,
    /// The inode of the entry on its volume (`st_ino`).
    pub(crate) ino: u64,
    /// The user of the entry (`st_uid`).
    pub(crate) uid: u32,
    /// The group of the entry (`st_gid`).
    pub(crate) gid: u32,
    _rest: [u64; 15],
}
