//! The [`Host`] of the guest: every operating-system service of RustPython
//! over the eDMA rings of `wasm-direct-core` and one `wasm-direct-fs` store.
//!
//! - Python path `/a/b` names store name `a/b`; a relative path joins the
//!   working directory first.
//! - A file is one stored object. Opening it reads the object into guest
//!   memory; `fsync` and `close` write a changed buffer back, and so does any
//!   path operation on the same name, so every path call sees the bytes written
//!   so far.
//! - The names of the store live in a [`Tree`] the work lists before the
//!   program starts; every path call reads it, and every write, unlink, rename,
//!   `mkdir` and `rmdir` updates it.
//! - Descriptors 0, 1 and 2 are the eDMA pipes of the work. Sockets ride the
//!   eDMA socket ring, and `socketpair` joins two guest buffers.
//! - Every pipe read and write asks for the bytes one call moves, so each eDMA
//!   call completes in place: a call asking for its whole count waits for it on
//!   a local work of the host.

use alloc::{boxed::Box, collections::BTreeMap, string::String, vec::Vec};
use core::{cell::RefCell, fmt, future::poll_fn, pin::Pin, time::Duration};

use rustpython_std::{
    host::{Host, PollFd, SockAddr, SocketKind, Stat},
    io,
    net::Shutdown,
    os::{
        fd::RawFd,
        polyasm::{
            errno::{
                E2BIG, EADDRINUSE, EADDRNOTAVAIL, EAFNOSUPPORT, EAGAIN, EBADF,
                EBUSY, ECONNABORTED, ECONNREFUSED, ECONNRESET, EDEADLK, EDQUOT,
                EEXIST, EFBIG, EHOSTUNREACH, EINTR, EINVAL, EISDIR, EMLINK,
                ENAMETOOLONG, ENETDOWN, ENETUNREACH, ENOENT, ENOMEM, ENOSPC,
                ENOSYS, ENOTCONN, ENOTDIR, ENOTEMPTY, ENOTSOCK, EOPNOTSUPP,
                EPERM, EPIPE, EROFS, ESPIPE, ESTALE, ETIMEDOUT, ETXTBSY, EXDEV,
            },
            fcntl::{
                O_ACCMODE, O_APPEND, O_CREAT, O_DIRECTORY, O_EXCL, O_RDONLY,
                O_TRUNC, O_WRONLY, SEEK_CUR, SEEK_END, SEEK_SET,
            },
            poll::{POLLHUP, POLLIN, POLLNVAL, POLLOUT},
            stat::{S_IFDIR, S_IFIFO, S_IFREG, S_IFSOCK},
        },
    },
};
use rustpython_vm::host_env::socket::{MSG_DONTWAIT, MSG_PEEK};
use wasm_direct_core::{
    builtins,
    edma::stream::WorkStream,
    error::{Error, ErrorKind},
    fd::{IntoRawFd, OwnedFd},
    future::block_on,
    futures::Stream,
};
use wasm_direct_fs::Filesystem;

use crate::{
    consts::{
        CHUNK, DEVICE, DIRECTORY_MODE, FILE_MODE, FIRST_FD, INODE_BASIS,
        INODE_PRIME, NANOS_PER_MILLI, RETRY, STREAM_MODE, Stdio, UNNAMED,
    },
    tree::Tree,
};

/// The answer of one failed call: the Linux errno `code`.
const fn errno(code: i32) -> io::Error {
    io::Error::from_raw_os_error(code)
}

/// The Linux errno of an eDMA failure.
const fn os(error: &Error) -> io::Error {
    errno(match error.kind() {
        ErrorKind::AddrInUse => EADDRINUSE,
        ErrorKind::AddrNotAvailable => EADDRNOTAVAIL,
        ErrorKind::AlreadyExists => EEXIST,
        ErrorKind::ArgumentListTooLong => E2BIG,
        ErrorKind::BrokenPipe
        | ErrorKind::UnexpectedEof
        | ErrorKind::WriteZero => EPIPE,
        ErrorKind::ConnectionAborted => ECONNABORTED,
        ErrorKind::ConnectionRefused => ECONNREFUSED,
        ErrorKind::ConnectionReset => ECONNRESET,
        ErrorKind::CrossesDevices => EXDEV,
        ErrorKind::Deadlock => EDEADLK,
        ErrorKind::DirectoryNotEmpty => ENOTEMPTY,
        ErrorKind::ExecutableFileBusy => ETXTBSY,
        ErrorKind::FileTooLarge => EFBIG,
        ErrorKind::HostUnreachable => EHOSTUNREACH,
        ErrorKind::Interrupted => EINTR,
        ErrorKind::InvalidData | ErrorKind::InvalidInput | ErrorKind::Other => {
            EINVAL
        }
        ErrorKind::InvalidFilename => ENAMETOOLONG,
        ErrorKind::IsADirectory => EISDIR,
        ErrorKind::NetworkDown => ENETDOWN,
        ErrorKind::NetworkUnreachable => ENETUNREACH,
        ErrorKind::NotADirectory => ENOTDIR,
        ErrorKind::NotConnected => ENOTCONN,
        ErrorKind::NotFound => ENOENT,
        ErrorKind::NotSeekable => ESPIPE,
        ErrorKind::OutOfMemory => ENOMEM,
        ErrorKind::PermissionDenied => EPERM,
        ErrorKind::QuotaExceeded => EDQUOT,
        ErrorKind::ReadOnlyFilesystem => EROFS,
        ErrorKind::ResourceBusy => EBUSY,
        ErrorKind::StaleNetworkFileHandle => ESTALE,
        ErrorKind::StorageFull => ENOSPC,
        ErrorKind::TimedOut => ETIMEDOUT,
        ErrorKind::TooManyLinks => EMLINK,
        ErrorKind::Unsupported => ENOSYS,
        ErrorKind::WouldBlock => EAGAIN,
    })
}

/// Whether an eDMA failure says the operation would wait.
const fn waits(error: &Error) -> bool {
    matches!(error.kind(), ErrorKind::WouldBlock)
}

/// Sleeps [`RETRY`] before the next nonblocking attempt.
fn pause() -> io::Result<()> {
    block_on(builtins::time::sleep(RETRY)).map_err(|error| os(&error))
}

/// The inode number of a store name: its FNV-1a fold.
fn inode(name: &str) -> u64 {
    name.bytes().fold(INODE_BASIS, |state, byte| {
        (state ^ u64::from(byte)).wrapping_mul(INODE_PRIME)
    })
}

/// Milliseconds of the store as nanoseconds.
const fn nanos(millis: i64) -> i64 {
    millis.saturating_mul(NANOS_PER_MILLI)
}

/// The parent name of a store name; the root is its own parent.
fn parent(name: &str) -> &str {
    name.rsplit_once('/').map_or("", |(parent, _)| parent)
}

/// The status of a stream of mode `kind`.
const fn stream(kind: u32) -> Stat {
    Stat {
        mode: kind | STREAM_MODE,
        size: 0,
        atime_ns: 0,
        mtime_ns: 0,
        ctime_ns: 0,
        ino: 0,
        dev: 0,
        nlink: 1,
        uid: 0,
        gid: 0,
    }
}

/// The status of the directory `name`.
fn directory(name: &str) -> Stat {
    Stat {
        mode: S_IFDIR | DIRECTORY_MODE,
        ino: inode(name),
        dev: DEVICE,
        nlink: 2,
        ..stream(0)
    }
}

/// One file held in guest memory while open.
struct File {
    /// The store name; `None` once the name is unlinked.
    name: Option<String>,
    data: Vec<u8>,
    position: usize,
    readable: bool,
    writable: bool,
    append: bool,
    /// Whether `data` holds bytes the store lacks.
    dirty: bool,
}

/// One socket of the eDMA socket ring.
struct Socket {
    /// The descriptor of the host.
    fd: RawFd,
    /// Bytes received and still unread.
    peek: Vec<u8>,
    /// Whether the peer has closed its half.
    eof: bool,
    blocking: bool,
    listening: bool,
    /// The connections a listening socket accepts: one multishot eDMA work.
    incoming: Option<Pin<Box<WorkStream<OwnedFd>>>>,
    local: SockAddr,
    peer: SockAddr,
}

/// One end of a `socketpair`.
struct Pair {
    /// The descriptor of the other end; `None` once it closes.
    peer: Option<RawFd>,
    /// Bytes the other end wrote and this end has yet to read.
    incoming: Vec<u8>,
    blocking: bool,
}

/// What one descriptor names.
enum Entry {
    /// Standard input: bytes read and still unread, and whether the pipe has
    /// ended.
    Input {
        pending: Vec<u8>,
        eof: bool,
        blocking: bool,
    },
    /// Standard output or standard error.
    Output,
    File(File),
    Directory(String),
    Socket(Socket),
    Pair(Pair),
}

/// The next move of a read or a write.
enum Step {
    /// The call completes with this count.
    Done(usize),
    /// The call goes to the socket path.
    Socket,
    /// Standard input waits for bytes; standard output writes to its pipe.
    Wait,
}

/// One part of a path between two separators.
enum Part<'a> {
    /// An empty part or `.`, which names the directory it stands in.
    Current,
    /// `..`, which names the parent directory.
    Parent,
    Name(&'a str),
}

impl<'a> Part<'a> {
    /// The part `text` names.
    fn of(text: &'a str) -> Self {
        match text {
            "" | "." => Self::Current,
            ".." => Self::Parent,
            name => Self::Name(name),
        }
    }
}

/// Where the bytes of a send go.
enum Route {
    /// The host socket, and whether the send waits for room.
    Host(RawFd, bool),
    /// The other end of a socket pair.
    Peer(RawFd),
}

/// The mutable state of the guest.
struct State {
    /// The store name of the working directory.
    cwd: String,
    entries: BTreeMap<RawFd, Entry>,
    /// The names of the store.
    tree: Tree,
    /// The last monotonic reading.
    clock: Duration,
}

/// The host of the guest.
pub(crate) struct Guest {
    fs: Filesystem,
    argv: Vec<Vec<u8>>,
    environ: Vec<(Vec<u8>, Vec<u8>)>,
    state: RefCell<State>,
}

// SAFETY: a PolyASM guest runs one thread, so the state is reached from that
// thread alone.
unsafe impl Sync for Guest {}

impl Guest {
    /// The host of the store `fs`, whose names `tree` holds, with standard
    /// input starting at `stdin`.
    pub(crate) fn new(
        fs: Filesystem,
        tree: Tree,
        argv: Vec<Vec<u8>>,
        environ: Vec<(Vec<u8>, Vec<u8>)>,
        cwd: &[u8],
        stdin: Vec<u8>,
    ) -> io::Result<Self> {
        let mut entries = BTreeMap::new();
        entries.insert(
            Stdio::Input.descriptor(),
            Entry::Input {
                pending: stdin,
                eof: false,
                blocking: true,
            },
        );
        entries.insert(Stdio::Output.descriptor(), Entry::Output);
        entries.insert(Stdio::Error.descriptor(), Entry::Output);
        let guest = Self {
            fs,
            argv,
            environ,
            state: RefCell::new(State {
                cwd: String::new(),
                entries,
                tree,
                clock: Duration::ZERO,
            }),
        };
        let cwd = guest.name(cwd)?;
        guest.state.borrow_mut().cwd = cwd;
        Ok(guest)
    }

    /// The store name of the Python path `path`.
    fn name(&self, path: &[u8]) -> io::Result<String> {
        let path = str::from_utf8(path).map_err(|_| errno(EINVAL))?;
        let mut parts: Vec<&str> = Vec::new();
        let state = self.state.borrow();
        if !path.starts_with('/') {
            parts.extend(state.cwd.split('/').filter(|part| !part.is_empty()));
        }
        for part in path.split('/') {
            match Part::of(part) {
                Part::Current => {}
                Part::Parent => {
                    parts.pop();
                }
                Part::Name(name) => parts.push(name),
            }
        }
        Ok(parts.join("/"))
    }

    /// Whether `name` is a file.
    fn is_file(&self, name: &str) -> bool {
        self.state.borrow().tree.is_file(name)
    }

    /// The store row of the file `name`, `None` when no file has that name.
    fn file(&self, name: &str) -> io::Result<Option<wasm_direct_fs::Stat>> {
        if !self.is_file(name) {
            return Ok(None);
        }
        match block_on(self.fs.stat(name)) {
            Ok(stat) => Ok(Some(stat)),
            Err(error) if matches!(error.kind(), ErrorKind::NotFound) => {
                Ok(None)
            }
            Err(error) => Err(os(&error)),
        }
    }

    /// Whether `name` is a directory.
    fn is_dir(&self, name: &str) -> bool {
        self.state.borrow().tree.is_dir(name)
    }

    /// Writes the buffer of one open file back to the store.
    fn write_back(&self, file: &mut File) -> io::Result<()> {
        if let (true, Some(name)) = (file.dirty, &file.name) {
            block_on(self.fs.write(name, &file.data))
                .map_err(|error| os(&error))?;
            file.dirty = false;
            self.state.borrow_mut().tree.add_file(name);
        }
        Ok(())
    }

    /// Writes back every open file whose name `matches`.
    fn settle(&self, matches: impl Fn(&str) -> bool) -> io::Result<()> {
        let mut files: Vec<(RawFd, File)> = Vec::new();
        {
            let mut state = self.state.borrow_mut();
            let fds: Vec<RawFd> = state
                .entries
                .iter()
                .filter_map(|(fd, entry)| match entry {
                    Entry::File(File {
                        name: Some(name),
                        dirty: true,
                        ..
                    }) if matches(name) => Some(*fd),
                    _ => None,
                })
                .collect();
            for fd in fds {
                if let Some(Entry::File(file)) = state.entries.remove(&fd) {
                    files.push((fd, file));
                }
            }
        }
        let mut result = Ok(());
        for (fd, mut file) in files {
            result = result.and(self.write_back(&mut file));
            self.state
                .borrow_mut()
                .entries
                .insert(fd, Entry::File(file));
        }
        result
    }

    /// Writes back every open file.
    fn settle_all(&self) -> io::Result<()> {
        self.settle(|_| true)
    }

    /// Writes back every open file and publishes the store's records of the
    /// run, as the work ends.
    pub(crate) fn finish(&self) -> io::Result<()> {
        self.settle_all()?;
        block_on(self.fs.flush()).map_err(|error| os(&error))
    }

    /// Takes the lowest free descriptor for `entry`.
    fn insert(&self, entry: Entry) -> RawFd {
        let mut state = self.state.borrow_mut();
        let mut fd = FIRST_FD;
        while state.entries.contains_key(&fd) {
            fd += 1;
        }
        state.entries.insert(fd, entry);
        fd
    }

    /// Runs `op` on the entry of `fd`.
    fn with<T>(
        &self,
        fd: RawFd,
        op: impl FnOnce(&mut Entry) -> io::Result<T>,
    ) -> io::Result<T> {
        let mut state = self.state.borrow_mut();
        let entry = state.entries.get_mut(&fd).ok_or(errno(EBADF))?;
        op(entry)
    }

    /// Runs `op` on the socket of `fd`.
    fn with_socket<T>(
        &self,
        fd: RawFd,
        op: impl FnOnce(&mut Socket) -> io::Result<T>,
    ) -> io::Result<T> {
        self.with(fd, |entry| match entry {
            Entry::Socket(socket) => op(socket),
            _ => Err(errno(ENOTSOCK)),
        })
    }

    /// Moves bytes of standard input into its buffer without waiting.
    fn fill_input(pending: &mut Vec<u8>, eof: &mut bool) -> io::Result<()> {
        if *eof {
            return Ok(());
        }
        match block_on(builtins::pipe::read(
            Stdio::Input.descriptor(),
            pending,
            CHUNK,
            true,
        )) {
            Ok(0) => *eof = true,
            Ok(_) => {}
            Err(error) if waits(&error) => {}
            Err(error) => return Err(os(&error)),
        }
        Ok(())
    }

    /// Moves received bytes of a socket into its buffer without waiting.
    fn fill_socket(socket: &mut Socket) -> io::Result<()> {
        if socket.eof || socket.listening {
            return Ok(());
        }
        match block_on(builtins::socket::recv(
            socket.fd,
            &mut socket.peek,
            CHUNK,
            true,
        )) {
            Ok(0) => socket.eof = true,
            Ok(_) => {}
            Err(error) if waits(&error) => {}
            Err(error) => return Err(os(&error)),
        }
        Ok(())
    }

    /// The ready events of `fd` among `events`, filling the buffers of
    /// streams on the way.
    fn revents(&self, fd: RawFd, events: i16) -> io::Result<i16> {
        if fd < 0 {
            return Ok(0);
        }
        let mut state = self.state.borrow_mut();
        let ready = match state.entries.get_mut(&fd) {
            None => return Ok(POLLNVAL),
            Some(Entry::Input { pending, eof, .. }) => {
                if events & POLLIN != 0 && pending.is_empty() {
                    Self::fill_input(pending, eof)?;
                }
                match (pending.is_empty(), *eof) {
                    (false, _) => POLLIN,
                    (true, true) => POLLIN | POLLHUP,
                    (true, false) => 0,
                }
            }
            Some(Entry::Output) => POLLOUT,
            Some(Entry::File(_) | Entry::Directory(_)) => POLLIN | POLLOUT,
            Some(Entry::Socket(socket)) => {
                if socket.listening {
                    POLLIN
                } else {
                    if events & POLLIN != 0 && socket.peek.is_empty() {
                        Self::fill_socket(socket)?;
                    }
                    match (socket.peek.is_empty(), socket.eof) {
                        (false, _) => POLLIN | POLLOUT,
                        (true, true) => POLLIN | POLLOUT | POLLHUP,
                        (true, false) => POLLOUT,
                    }
                }
            }
            Some(Entry::Pair(pair)) => {
                match (pair.incoming.is_empty(), pair.peer) {
                    (false, _) => POLLIN | POLLOUT,
                    (true, None) => POLLIN | POLLHUP,
                    (true, Some(_)) => POLLOUT,
                }
            }
        };
        Ok(ready & (events | POLLHUP))
    }

    /// Opens a socket of `kind` through `open` and keeps it.
    fn open_socket(
        &self,
        fd: wasm_direct_core::result::Result<wasm_direct_core::fd::OwnedFd>,
        local: SockAddr,
        peer: SockAddr,
    ) -> io::Result<RawFd> {
        let fd = fd.map_err(|error| os(&error))?.into_raw_fd();
        Ok(self.insert(Entry::Socket(Socket {
            fd,
            peek: Vec::new(),
            eof: false,
            blocking: true,
            listening: false,
            incoming: None,
            local,
            peer,
        })))
    }
}

impl Host for Guest {
    fn argv(&self) -> Vec<Vec<u8>> {
        self.argv.clone()
    }

    fn environ(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.environ.clone()
    }

    fn exit(&self, code: i32) -> ! {
        let finished = self.finish();
        panic!("python exits with status {code} ({finished:?})")
    }

    fn warn(&self, message: fmt::Arguments<'_>) {
        ::wasm_direct_core::tracing::warn!("{message}");
    }

    fn open(&self, path: &[u8], flags: i32, _mode: u32) -> io::Result<RawFd> {
        let name = self.name(path)?;
        let access = flags & O_ACCMODE;
        let readable = access != O_WRONLY;
        let writable = access != O_RDONLY;
        if flags & O_DIRECTORY != 0 || name.is_empty() {
            return match (self.is_dir(&name), writable) {
                (true, false) => Ok(self.insert(Entry::Directory(name))),
                (true, true) => Err(errno(EISDIR)),
                (false, _) => Err(errno(ENOTDIR)),
            };
        }
        self.settle(|open| open == name)?;
        let (data, dirty) = match self.file(&name)? {
            Some(_) if flags & O_CREAT != 0 && flags & O_EXCL != 0 => {
                return Err(errno(EEXIST));
            }
            Some(_) if flags & O_TRUNC != 0 && writable => (Vec::new(), true),
            Some(_) => (
                block_on(self.fs.read(&name)).map_err(|error| os(&error))?,
                false,
            ),
            None if self.is_dir(&name) => {
                return if writable {
                    Err(errno(EISDIR))
                } else {
                    Ok(self.insert(Entry::Directory(name)))
                };
            }
            None if flags & O_CREAT == 0 => return Err(errno(ENOENT)),
            None if !self.is_dir(parent(&name)) => return Err(errno(ENOENT)),
            None => (Vec::new(), true),
        };
        Ok(self.insert(Entry::File(File {
            name: Some(name),
            data,
            position: 0,
            readable,
            writable,
            append: flags & O_APPEND != 0,
            dirty,
        })))
    }

    fn close(&self, fd: RawFd) -> io::Result<()> {
        if Stdio::ALL.iter().any(|stream| stream.descriptor() == fd) {
            return Ok(());
        }
        let entry = self
            .state
            .borrow_mut()
            .entries
            .remove(&fd)
            .ok_or(errno(EBADF))?;
        match entry {
            Entry::File(mut file) => self.write_back(&mut file),
            Entry::Socket(socket) => block_on(builtins::pipe::close(socket.fd))
                .map_err(|error| os(&error)),
            Entry::Pair(pair) => {
                if let Some(peer) = pair.peer
                    && let Some(Entry::Pair(other)) =
                        self.state.borrow_mut().entries.get_mut(&peer)
                {
                    other.peer = None;
                }
                Ok(())
            }
            Entry::Input { .. } | Entry::Output | Entry::Directory(_) => Ok(()),
        }
    }

    fn read(&self, fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let step = self.with(fd, |entry| match entry {
                Entry::Input {
                    pending,
                    eof,
                    blocking,
                } => {
                    if pending.is_empty() {
                        Self::fill_input(pending, eof)?;
                    }
                    if !pending.is_empty() || *eof {
                        let count = buf.len().min(pending.len());
                        buf[..count].copy_from_slice(&pending[..count]);
                        pending.drain(..count);
                        Ok(Step::Done(count))
                    } else if *blocking {
                        Ok(Step::Wait)
                    } else {
                        Err(errno(EAGAIN))
                    }
                }
                Entry::File(file) if file.readable => {
                    let start = file.position.min(file.data.len());
                    let count = buf.len().min(file.data.len() - start);
                    buf[..count]
                        .copy_from_slice(&file.data[start..start + count]);
                    file.position = start + count;
                    Ok(Step::Done(count))
                }
                Entry::Socket(_) | Entry::Pair(_) => Ok(Step::Socket),
                Entry::Directory(_) => Err(errno(EISDIR)),
                Entry::Output | Entry::File(_) => Err(errno(EBADF)),
            })?;
            match step {
                Step::Done(count) => return Ok(count),
                Step::Socket => return self.recv(fd, buf, 0),
                Step::Wait => pause()?,
            }
        }
    }

    fn write(&self, fd: RawFd, buf: &[u8]) -> io::Result<usize> {
        let step = self.with(fd, |entry| match entry {
            Entry::Output => Ok(Step::Wait),
            Entry::File(file) if file.writable => {
                if file.append {
                    file.position = file.data.len();
                }
                let end = file.position + buf.len();
                if file.data.len() < end {
                    file.data.resize(end, 0);
                }
                file.data[file.position..end].copy_from_slice(buf);
                file.position = end;
                file.dirty = true;
                Ok(Step::Done(buf.len()))
            }
            Entry::Socket(_) | Entry::Pair(_) => Ok(Step::Socket),
            Entry::Directory(_) => Err(errno(EISDIR)),
            Entry::Input { .. } | Entry::File(_) => Err(errno(EBADF)),
        })?;
        match step {
            Step::Done(count) => Ok(count),
            Step::Socket => self.send(fd, buf, 0),
            Step::Wait => {
                let count = u64::try_from(buf.len()).unwrap_or(u64::MAX);
                let written =
                    block_on(builtins::pipe::write(buf, fd, count, true))
                        .map_err(|error| os(&error))?;
                Ok(usize::try_from(written).unwrap_or(buf.len()))
            }
        }
    }

    fn seek(&self, fd: RawFd, offset: i64, whence: i32) -> io::Result<u64> {
        self.with(fd, |entry| match entry {
            Entry::File(file) => {
                let base = match whence {
                    SEEK_SET => 0,
                    SEEK_CUR => file.position,
                    SEEK_END => file.data.len(),
                    _ => return Err(errno(EINVAL)),
                };
                let base = i64::try_from(base).map_err(|_| errno(EINVAL))?;
                let position = base
                    .checked_add(offset)
                    .and_then(|position| usize::try_from(position).ok())
                    .ok_or(errno(EINVAL))?;
                file.position = position;
                u64::try_from(position).map_err(|_| errno(EINVAL))
            }
            Entry::Directory(_) => Ok(0),
            _ => Err(errno(ESPIPE)),
        })
    }

    fn fstat(&self, fd: RawFd) -> io::Result<Stat> {
        let named = self.with(fd, |entry| match entry {
            Entry::Input { .. } | Entry::Output => Ok(Err(stream(S_IFIFO))),
            Entry::Socket(_) | Entry::Pair(_) => Ok(Err(stream(S_IFSOCK))),
            Entry::Directory(name) => Ok(Err(directory(name))),
            Entry::File(file) => Ok(Ok((
                file.name.clone(),
                u64::try_from(file.data.len()).unwrap_or(u64::MAX),
            ))),
        })?;
        let (name, size) = match named {
            Err(stat) => return Ok(stat),
            Ok(named) => named,
        };
        let row = match &name {
            Some(name) => self.file(name)?,
            None => None,
        };
        let (created, modified) =
            row.map_or((0, 0), |row| (row.created, row.modified));
        Ok(Stat {
            mode: S_IFREG | FILE_MODE,
            size,
            atime_ns: nanos(modified),
            mtime_ns: nanos(modified),
            ctime_ns: nanos(created.max(modified)),
            ino: name.as_deref().map_or(0, inode),
            dev: DEVICE,
            nlink: u64::from(name.is_some()),
            uid: 0,
            gid: 0,
        })
    }

    fn ftruncate(&self, fd: RawFd, len: u64) -> io::Result<()> {
        self.with(fd, |entry| match entry {
            Entry::File(file) if file.writable => {
                let len = usize::try_from(len).map_err(|_| errno(EFBIG))?;
                file.data.resize(len, 0);
                file.dirty = true;
                Ok(())
            }
            _ => Err(errno(EINVAL)),
        })
    }

    fn fsync(&self, fd: RawFd) -> io::Result<()> {
        let file = self.with(fd, |entry| match entry {
            Entry::File(file) => Ok(file.name.clone()),
            _ => Err(errno(EINVAL)),
        })?;
        match file {
            Some(name) => self.settle(|open| open == name),
            None => Ok(()),
        }
    }

    fn set_blocking(&self, fd: RawFd, wait: bool) -> io::Result<()> {
        self.with(fd, |entry| {
            match entry {
                Entry::Input { blocking, .. }
                | Entry::Socket(Socket { blocking, .. })
                | Entry::Pair(Pair { blocking, .. }) => *blocking = wait,
                Entry::Output | Entry::File(_) | Entry::Directory(_) => {}
            }
            Ok(())
        })
    }

    fn poll(
        &self,
        fds: &mut [PollFd],
        timeout: Option<Duration>,
    ) -> io::Result<usize> {
        let deadline = match timeout {
            Some(timeout) => Some(self.monotonic()? + timeout),
            None => None,
        };
        loop {
            let mut ready = 0;
            for fd in fds.iter_mut() {
                fd.revents = self.revents(fd.fd, fd.events)?;
                ready += usize::from(fd.revents != 0);
            }
            let expired = match deadline {
                Some(deadline) => self.monotonic()? >= deadline,
                None => false,
            };
            if ready > 0 || expired {
                return Ok(ready);
            }
            pause()?;
        }
    }

    fn stat(&self, path: &[u8]) -> io::Result<Stat> {
        let name = self.name(path)?;
        self.settle(|open| open == name)?;
        match self.file(&name)? {
            Some(row) => Ok(Stat {
                mode: S_IFREG | FILE_MODE,
                size: row.size,
                atime_ns: nanos(row.modified),
                mtime_ns: nanos(row.modified),
                ctime_ns: nanos(row.created.max(row.modified)),
                ino: inode(&name),
                dev: DEVICE,
                nlink: 1,
                uid: 0,
                gid: 0,
            }),
            None if self.is_dir(&name) => Ok(directory(&name)),
            None => Err(errno(ENOENT)),
        }
    }

    fn listdir(&self, path: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        let name = self.name(path)?;
        self.settle_all()?;
        let state = self.state.borrow();
        if !state.tree.is_dir(&name) {
            return Err(errno(if state.tree.is_file(&name) {
                ENOTDIR
            } else {
                ENOENT
            }));
        }
        Ok(state
            .tree
            .children(&name)
            .into_iter()
            .map(String::into_bytes)
            .collect())
    }

    fn mkdir(&self, path: &[u8], _mode: u32) -> io::Result<()> {
        let name = self.name(path)?;
        let mut state = self.state.borrow_mut();
        if state.tree.is_dir(&name) || state.tree.is_file(&name) {
            return Err(errno(EEXIST));
        }
        if !state.tree.is_dir(parent(&name)) {
            return Err(errno(ENOENT));
        }
        state.tree.add_dir(&name);
        Ok(())
    }

    fn rmdir(&self, path: &[u8]) -> io::Result<()> {
        let name = self.name(path)?;
        self.settle_all()?;
        let mut state = self.state.borrow_mut();
        if name.is_empty() {
            return Err(errno(EBUSY));
        }
        if !state.tree.is_dir(&name) {
            return Err(errno(if state.tree.is_file(&name) {
                ENOTDIR
            } else {
                ENOENT
            }));
        }
        if !state.tree.children(&name).is_empty() {
            return Err(errno(ENOTEMPTY));
        }
        state.tree.remove_dir(&name);
        Ok(())
    }

    fn unlink(&self, path: &[u8]) -> io::Result<()> {
        let name = self.name(path)?;
        self.settle(|open| open == name)?;
        if !self.is_file(&name) {
            return Err(errno(if self.is_dir(&name) {
                EISDIR
            } else {
                ENOENT
            }));
        }
        block_on(self.fs.delete(&name)).map_err(|error| os(&error))?;
        let mut state = self.state.borrow_mut();
        state.tree.remove_file(&name);
        for entry in state.entries.values_mut() {
            if let Entry::File(file) = entry
                && file.name.as_deref() == Some(name.as_str())
            {
                file.name = None;
            }
        }
        Ok(())
    }

    fn rename(&self, from: &[u8], to: &[u8]) -> io::Result<()> {
        let from = self.name(from)?;
        let to = self.name(to)?;
        self.settle_all()?;
        if from.is_empty() || to.is_empty() {
            return Err(errno(EBUSY));
        }
        if !self.is_dir(parent(&to)) {
            return Err(errno(ENOENT));
        }
        if self.is_file(&from) {
            if self.is_dir(&to) {
                return Err(errno(EISDIR));
            }
            block_on(self.fs.rename(&from, &to)).map_err(|error| os(&error))?;
            let mut state = self.state.borrow_mut();
            state.tree.remove_file(&from);
            state.tree.add_file(&to);
            return Ok(());
        }
        if !self.is_dir(&from) {
            return Err(errno(ENOENT));
        }
        if self.is_file(&to)
            || to
                .strip_prefix(from.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        {
            return Err(errno(EINVAL));
        }
        let files = self.state.borrow().tree.files_inside(&from);
        for file in files {
            let moved = alloc::format!("{to}{}", &file[from.len()..]);
            block_on(self.fs.rename(&file, &moved))
                .map_err(|error| os(&error))?;
        }
        self.state.borrow_mut().tree.move_dir(&from, &to);
        Ok(())
    }

    fn getcwd(&self) -> io::Result<Vec<u8>> {
        Ok(alloc::format!("/{}", self.state.borrow().cwd).into_bytes())
    }

    fn chdir(&self, path: &[u8]) -> io::Result<()> {
        let name = self.name(path)?;
        if !self.is_dir(&name) {
            return Err(errno(if self.file(&name)?.is_some() {
                ENOTDIR
            } else {
                ENOENT
            }));
        }
        self.state.borrow_mut().cwd = name;
        Ok(())
    }

    fn wall_clock(&self) -> io::Result<Duration> {
        let now = block_on(builtins::clock::wall_clock_now())
            .map_err(|error| os(&error))?;
        let nanos = u64::try_from(now.as_nanosecond()).unwrap_or(0);
        Ok(Duration::from_nanos(nanos))
    }

    fn monotonic(&self) -> io::Result<Duration> {
        let now = self.wall_clock()?;
        let mut state = self.state.borrow_mut();
        state.clock = state.clock.max(now);
        Ok(state.clock)
    }

    fn sleep(&self, duration: Duration) -> io::Result<()> {
        block_on(builtins::time::sleep(duration)).map_err(|error| os(&error))
    }

    fn fill_random(&self, buf: &mut [u8]) -> io::Result<()> {
        block_on(builtins::clock::fill_random(buf)).map_err(|error| os(&error))
    }

    fn connect(
        &self,
        kind: SocketKind,
        addr: &SockAddr,
        _timeout: Option<Duration>,
    ) -> io::Result<RawFd> {
        let SockAddr::Inet(inet) = addr else {
            return Err(errno(EAFNOSUPPORT));
        };
        let fd = match kind {
            SocketKind::Stream => {
                block_on(builtins::socket::connect_tcp(*inet))
            }
            SocketKind::Datagram => {
                block_on(builtins::socket::connect_udp(*inet))
            }
        };
        self.open_socket(fd, UNNAMED, addr.clone())
    }

    fn bind(&self, kind: SocketKind, addr: &SockAddr) -> io::Result<RawFd> {
        let SockAddr::Inet(inet) = addr else {
            return Err(errno(EAFNOSUPPORT));
        };
        let fd = match kind {
            SocketKind::Stream => block_on(builtins::socket::bind_tcp(*inet)),
            SocketKind::Datagram => block_on(builtins::socket::bind_udp(*inet)),
        };
        self.open_socket(fd, addr.clone(), UNNAMED)
    }

    fn listen(&self, fd: RawFd, backlog: i32) -> io::Result<()> {
        let host = self.with_socket(fd, |socket| {
            socket.listening = true;
            Ok(socket.fd)
        })?;
        block_on(builtins::socket::listen(host, backlog))
            .map_err(|error| os(&error))?;
        let incoming =
            block_on(builtins::socket_stream::accept_multishot(host))
                .map_err(|error| os(&error))?;
        self.with_socket(fd, |socket| {
            socket.incoming = Some(Box::pin(incoming));
            Ok(())
        })
    }

    fn accept(&self, fd: RawFd) -> io::Result<(RawFd, SockAddr)> {
        let (incoming, local) = self.with_socket(fd, |socket| {
            Ok((socket.incoming.take(), socket.local.clone()))
        })?;
        let Some(mut incoming) = incoming else {
            return Err(errno(EINVAL));
        };
        let accepted = block_on(poll_fn(|cx| incoming.as_mut().poll_next(cx)));
        self.with_socket(fd, |socket| {
            socket.incoming = Some(incoming);
            Ok(())
        })?;
        let Some(accepted) = accepted else {
            return Err(errno(ECONNABORTED));
        };
        let fd = self.open_socket(accepted, local, UNNAMED)?;
        Ok((fd, UNNAMED))
    }

    fn send(&self, fd: RawFd, buf: &[u8], flags: i32) -> io::Result<usize> {
        let route = self.with(fd, |entry| match entry {
            Entry::Socket(socket) => Ok(Route::Host(
                socket.fd,
                socket.blocking && flags & MSG_DONTWAIT == 0,
            )),
            Entry::Pair(pair) => pair.peer.map(Route::Peer).ok_or(errno(EPIPE)),
            _ => Err(errno(ENOTSOCK)),
        })?;
        match route {
            Route::Peer(peer) => self.with(peer, |entry| match entry {
                Entry::Pair(other) => {
                    other.incoming.extend_from_slice(buf);
                    Ok(buf.len())
                }
                _ => Err(errno(EPIPE)),
            }),
            Route::Host(host, blocking) => loop {
                let count = u64::try_from(buf.len()).unwrap_or(u64::MAX);
                match block_on(builtins::socket::send(buf, host, count, true)) {
                    Ok(sent) => {
                        return Ok(usize::try_from(sent).unwrap_or(buf.len()));
                    }
                    Err(error) if waits(&error) && blocking => pause()?,
                    Err(error) => return Err(os(&error)),
                }
            },
        }
    }

    fn recv(&self, fd: RawFd, buf: &mut [u8], flags: i32) -> io::Result<usize> {
        let peek = flags & MSG_PEEK != 0;
        loop {
            let received = self.with(fd, |entry| {
                let (incoming, eof, blocking) = match entry {
                    Entry::Socket(socket) => {
                        if socket.peek.is_empty() {
                            Self::fill_socket(socket)?;
                        }
                        (&mut socket.peek, socket.eof, socket.blocking)
                    }
                    Entry::Pair(pair) => {
                        (&mut pair.incoming, pair.peer.is_none(), pair.blocking)
                    }
                    _ => return Err(errno(ENOTSOCK)),
                };
                if !incoming.is_empty() || eof {
                    let count = buf.len().min(incoming.len());
                    buf[..count].copy_from_slice(&incoming[..count]);
                    if !peek {
                        incoming.drain(..count);
                    }
                    return Ok(Some(count));
                }
                if blocking && flags & MSG_DONTWAIT == 0 {
                    Ok(None)
                } else {
                    Err(errno(EAGAIN))
                }
            })?;
            match received {
                Some(count) => return Ok(count),
                None => pause()?,
            }
        }
    }

    fn shutdown(&self, fd: RawFd, how: Shutdown) -> io::Result<()> {
        self.with(fd, |entry| match (entry, how) {
            (Entry::Socket(socket), Shutdown::Read) => {
                socket.eof = true;
                Ok(())
            }
            (Entry::Pair(pair), Shutdown::Read) => {
                pair.peer = None;
                Ok(())
            }
            (Entry::Socket(_) | Entry::Pair(_), _) => Err(errno(EOPNOTSUPP)),
            _ => Err(errno(ENOTSOCK)),
        })
    }

    fn socketpair(&self) -> io::Result<(RawFd, RawFd)> {
        let a = self.insert(Entry::Pair(Pair {
            peer: None,
            incoming: Vec::new(),
            blocking: true,
        }));
        let b = self.insert(Entry::Pair(Pair {
            peer: Some(a),
            incoming: Vec::new(),
            blocking: true,
        }));
        self.with(a, |entry| {
            if let Entry::Pair(pair) = entry {
                pair.peer = Some(b);
            }
            Ok(())
        })?;
        Ok((a, b))
    }

    fn local_addr(&self, fd: RawFd) -> io::Result<SockAddr> {
        self.with(fd, |entry| match entry {
            Entry::Socket(socket) => Ok(socket.local.clone()),
            Entry::Pair(_) => Ok(SockAddr::Unix(Vec::new())),
            _ => Err(errno(ENOTSOCK)),
        })
    }

    fn peer_addr(&self, fd: RawFd) -> io::Result<SockAddr> {
        self.with(fd, |entry| match entry {
            Entry::Socket(socket) => Ok(socket.peer.clone()),
            Entry::Pair(_) => Ok(SockAddr::Unix(Vec::new())),
            _ => Err(errno(ENOTSOCK)),
        })
    }
}
