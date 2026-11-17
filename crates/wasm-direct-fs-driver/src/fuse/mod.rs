//! The FUSE drive of a mount on Linux.

mod consts;

use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::str;

use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind, bail},
    fd::{AsRawFd, OwnedFd},
    fs::{FileMetadata, FileOptions},
    path::PathBuf,
    primitive::{ShortPrimitive, U64Primitive},
    result::Result,
    sys::device::nvme::squeue::NvmeCommandOpcode,
};
use wasm_direct_fs_websocket::{
    command::Command, completion::Completion, record::Record,
};

use crate::{
    link::Link,
    os::linux::{mount, umount2},
};

use self::consts::{
    ACCESS, BATCH_FORGET, BLOCK, BLOCK_SIZE, BUFFER, CID, CREATE, DEVICE,
    DIRENT, DIRENT_ALIGN, EIO, FATTR_SIZE, FAULTS, FLAGS, FLUSH, FORGET,
    FORGET_ONE, FSTYPE, FSYNC, FSYNCDIR, GETATTR, INIT, INIT_FLAGS, INIT_OUT,
    INTERRUPT, KIND_SHIFT, LOOKUP, MAJOR, MAX_WRITE, MINOR, MKDIR, MNT_DETACH,
    NAME_LENGTH, OPEN, OPEN_OUT, OPENDIR, OPTIONS, OUT_HEADER, READ, READDIR,
    RELEASE, RELEASEDIR, RENAME, RENAME2, RMDIR, ROOT, SETATTR, SOURCE, STATFS,
    STATFS_OUT, UNKNOWN_INO, UNLINK, VALID, WRITE, at,
};

/// The fields of the head of one request the drive reads
/// (`fuse_in_header`).
#[derive(Copy, Clone, Debug)]
struct Request {
    opcode: u32,
    unique: u64,
    nodeid: u64,
    uid: u32,
    gid: u32,
}

// 교시: "Windows/Linux 에서의 마운트 빨리 구현해라. 마운트 드라이버는
// NVMe-over-WebSocket, FS-over-WebSocket 만 허용하고, 예외는 없다." and
// "Linux 에서는 gvfs 를 우선 사용하되 없으면 /run (root) 혹은 /run/user/<uid>
// (user) 등에서 적절한 하위 디렉토리 구성을 하여 마운트하라." and "마운트 시
// 드라이브 심볼 "D:" 등은 내 입장에서 편리하게 사용할 수 있는 형태를 의미한다."
// and "컨트롤러는 모든 권한을 무제한으로 여므로, 권한 제어나 접근 제한 기능이
// 존재하면 안 된다."
/// The FUSE drive of one resource of a controller on Linux: the kernel hands
/// each file work under the mount point to /dev/fuse, the drive reads it
/// through one eDMA read, asks the controller through its `Link` the one
/// FS-over-WebSocket command of the work, and writes the answer through one
/// eDMA write, the way an NVMe host driver turns each block work into one
/// submission and reaps its completion. Each node of the kernel names the
/// path of the resource its lookup found. The drive gives every user every
/// right. While no work comes the one read of /dev/fuse waits in the eDMA
/// kind of wasm-direct-core, so a drive at rest spends zero CPU, and the
/// unmount ends that read, so the drive ends by itself.
pub struct Fuse {
    device: OwnedFd,
    link: Link,
    message: Vec<u8>,
    answer: Vec<u8>,
    nodes: BTreeMap<u64, String>,
    ids: BTreeMap<String, u64>,
    next: u64,
}

impl Fuse {
    /// Opens /dev/fuse and mounts the resource `root` of the controller
    /// behind `link` at the directory `point`; a mount the kernel declines
    /// answers its error.
    pub async fn mount(link: Link, root: &str, point: &str) -> Result<Self> {
        let device = PathBuf::try_from(DEVICE)?;
        let options = FileOptions::default().read_write();
        let device = builtins::fs::open_file(&device, options).await?;
        let target = PathBuf::try_from(point)?;
        let data =
            PathBuf::try_from(format!("{OPTIONS}{}", device.as_raw_fd()))?;
        // SAFETY: each pointer names a C string that lives past the call.
        let mounted = unsafe {
            mount(
                SOURCE.as_ptr(),
                target.as_ptr(),
                FSTYPE.as_ptr(),
                FLAGS,
                data.as_ptr().cast(),
            )
        };
        if mounted != 0 {
            let error = Error::last_os_error();
            device.close().await?;
            return Err(error);
        }
        let nodes = BTreeMap::from([(ROOT, root.to_string())]);
        let ids = BTreeMap::from([(root.to_string(), ROOT)]);
        let (message, answer) = (Vec::new(), Vec::new());
        Ok(Self {
            device,
            link,
            message,
            answer,
            nodes,
            ids,
            next: ROOT + 1,
        })
    }

    /// Detaches the drive at `point`, so the read of its `serve` ends.
    pub fn unmount(point: &str) -> Result<()> {
        let target = PathBuf::try_from(point)?;
        // SAFETY: `target` names a C string that lives past the call.
        if unsafe { umount2(target.as_ptr(), MNT_DETACH) } != 0 {
            return Err(Error::last_os_error());
        }
        Ok(())
    }

    /// Answers each request of the kernel until the unmount ends the read of
    /// /dev/fuse, then closes the device and the link.
    pub async fn serve(mut self) -> Result<()> {
        let fd = self.device.as_raw_fd();
        let mut request = Vec::new();
        let mut reply = Vec::new();
        let mut written = Ok(());
        // Each read of /dev/fuse answers one request, so the read completes
        // at its first progress (`nonblock`, core edma/io_uring/io.rs:156);
        // a full read would wait for `BUFFER` bytes of later requests.
        while builtins::pipe::read(fd, &mut request, BUFFER, true)
            .await
            .is_ok()
        {
            let body = request.get(at::BODY..).unwrap_or_default();
            if let Ok(head) = Self::head(&request) {
                if [FORGET, BATCH_FORGET, INTERRUPT].contains(&head.opcode) {
                    self.forget(head, body);
                } else {
                    reply.clear();
                    reply.resize(OUT_HEADER, 0);
                    let error = match self.answer(head, body, &mut reply).await
                    {
                        Ok(()) => 0,
                        Err(error) => {
                            reply.truncate(OUT_HEADER);
                            Self::errno(&error)
                        }
                    };
                    let len = Self::length(reply.len());
                    reply[..OUT_HEADER / 2].copy_from_slice(
                        &[len.to_ne_bytes(), error.to_ne_bytes()].concat(),
                    );
                    reply[OUT_HEADER / 2..OUT_HEADER]
                        .copy_from_slice(&head.unique.to_ne_bytes());
                    let count = reply.len().to_u64();
                    // The answer of a request the kernel interrupted and
                    // dropped answers ENOENT (fuse(4)), and the drive serves
                    // on; any other failure ends it.
                    match builtins::pipe::write(&reply, fd, count, false).await
                    {
                        Err(error) if *error.kind() != ErrorKind::NotFound => {
                            written = Err(error);
                            break;
                        }
                        _ => {}
                    }
                }
            }
            request.clear();
        }
        let closed = self.device.close().await;
        written.and(closed).and(self.link.close().await)
    }

    /// The fields of the head of `request`; a shorter request answers
    /// `InvalidData`.
    fn head(request: &[u8]) -> Result<Request> {
        Ok(Request {
            opcode: Self::u32_at(request, at::OPCODE)?,
            unique: Self::u64_at(request, at::UNIQUE)?,
            nodeid: Self::u64_at(request, at::NODEID)?,
            uid: Self::u32_at(request, at::UID)?,
            gid: Self::u32_at(request, at::GID)?,
        })
    }

    /// The negative errno of `error` that the kernel takes in an answer.
    fn errno(error: &Error) -> i32 {
        let errno = FAULTS.iter().find(|(kind, _)| kind == error.kind());
        -errno.map_or(EIO, |(_, errno)| *errno)
    }

    /// The length of `bytes` bytes in a field of 32 bits: every answer of the
    /// drive stays within `BUFFER`.
    fn length(bytes: usize) -> u32 {
        u32::try_from(bytes).unwrap_or(u32::MAX)
    }

    /// Answers the request of `head` with its `body` after the head in
    /// `reply`, each file work one command of the link.
    async fn answer(
        &mut self,
        head: Request,
        body: &[u8],
        reply: &mut Vec<u8>,
    ) -> Result<()> {
        match head.opcode {
            INIT => {
                let readahead = Self::u32_at(body, at::INIT_READAHEAD)?;
                let flags = Self::u32_at(body, at::INIT_FLAGS)? & INIT_FLAGS;
                let start = reply.len();
                Self::put32(reply, &[MAJOR, MINOR, readahead, flags, 0]);
                Self::put32(reply, &[MAX_WRITE, 1]);
                reply.resize(start + INIT_OUT, 0);
            }
            LOOKUP => {
                let path = self.child(head.nodeid, Self::name(body)?)?;
                self.entry(head, path, reply).await?;
            }
            GETATTR | SETATTR => {
                let path = self.path(head.nodeid)?;
                if head.opcode == SETATTR
                    && Self::u32_at(body, 0)? & FATTR_SIZE != 0
                {
                    let size = Self::u64_at(body, at::SETATTR_SIZE)?;
                    self.command(Command::RESIZE, &path, size, &[]).await?;
                }
                let metadata = self.stat(&path).await?;
                Self::put64(reply, &[VALID, 0]);
                Self::attr(reply, head, head.nodeid, metadata);
            }
            MKDIR | CREATE => {
                let (opcode, name) = if head.opcode == MKDIR {
                    (Command::DIRECTORY, at::NAME_MKDIR)
                } else {
                    (Command::CREATE, at::NAME_CREATE)
                };
                let name = body.get(name..).unwrap_or_default();
                let path = self.child(head.nodeid, Self::name(name)?)?;
                self.command(opcode, &path, 0, &[]).await?;
                self.entry(head, path, reply).await?;
                if head.opcode == CREATE {
                    reply.resize(reply.len() + OPEN_OUT, 0);
                }
            }
            UNLINK | RMDIR => {
                let path = self.child(head.nodeid, Self::name(body)?)?;
                self.command(Command::REMOVE, &path, 0, &[]).await?;
            }
            RENAME | RENAME2 => {
                let names = if head.opcode == RENAME {
                    at::NAME_RENAME
                } else {
                    at::NAME_RENAME2
                };
                let names = body.get(names..).unwrap_or_default();
                let from = Self::name(names)?;
                let to = names.get(from.len() + 1..).unwrap_or_default();
                let to = self.child(Self::u64_at(body, 0)?, Self::name(to)?)?;
                let from = self.child(head.nodeid, from)?;
                self.command(Command::RENAME, &from, 0, to.as_bytes())
                    .await?;
                self.moved(&from, &to);
            }
            OPEN | OPENDIR => reply.resize(reply.len() + OPEN_OUT, 0),
            READ => {
                let path = self.path(head.nodeid)?;
                let offset = Self::u64_at(body, at::OFFSET)?;
                let size = Self::u32_at(body, at::SIZE)?;
                let data =
                    self.ask(Command::READ, &path, offset, size, &[]).await?;
                reply.extend_from_slice(data);
            }
            WRITE => {
                let path = self.path(head.nodeid)?;
                let offset = Self::u64_at(body, at::OFFSET)?;
                let size = Self::u32_at(body, at::SIZE)?;
                let data = body.get(at::WRITE_DATA..).unwrap_or_default();
                let data = data.get(..size.to_usize()).unwrap_or(data);
                self.command(Command::WRITE, &path, offset, data).await?;
                Self::put32(reply, &[Self::length(data.len()), 0]);
            }
            READDIR => {
                let path = self.path(head.nodeid)?;
                let offset = Self::u64_at(body, at::OFFSET)?;
                let size =
                    Self::u32_at(body, at::SIZE)?.to_usize() + OUT_HEADER;
                let mut records =
                    self.ask(Command::LIST, &path, 0, 0, &[]).await?;
                let mut index = 0;
                while let Ok((record, rest)) = Record::decode(records) {
                    records = rest;
                    index += 1;
                    let name = record.name().as_bytes();
                    let length =
                        (DIRENT + name.len()).next_multiple_of(DIRENT_ALIGN);
                    if index <= offset {
                        continue;
                    }
                    if reply.len() + length > size {
                        break;
                    }
                    let start = reply.len();
                    let kind = record.metadata().mode >> KIND_SHIFT;
                    Self::put64(reply, &[UNKNOWN_INO, index]);
                    Self::put32(reply, &[Self::length(name.len()), kind]);
                    reply.extend_from_slice(name);
                    reply.resize(start + length, 0);
                }
            }
            STATFS => {
                let [statfs, counts] = STATFS_OUT;
                let start = reply.len();
                reply.resize(start + counts, 0);
                Self::put32(reply, &[BLOCK_SIZE, NAME_LENGTH, BLOCK_SIZE]);
                reply.resize(start + statfs, 0);
            }
            FSYNC => {
                let path = self.path(head.nodeid)?;
                self.command(Command::FLUSH, &path, 0, &[]).await?;
            }
            ACCESS | FLUSH | FSYNCDIR | RELEASE | RELEASEDIR => {}
            opcode => bail!(Unsupported, "request {opcode}"),
        }
        Ok(())
    }

    /// Asks the command `opcode` on `path` through the link and answers the
    /// data of its completion.
    async fn ask(
        &mut self,
        opcode: NvmeCommandOpcode,
        path: &str,
        offset: u64,
        length: u32,
        data: &[u8],
    ) -> Result<&[u8]> {
        self.message.clear();
        let command = Command::new(opcode, CID, path, offset, length, data)?;
        command.encode(&mut self.message);
        self.link.ask(&self.message, &mut self.answer).await?;
        let completion = Completion::decode(&self.answer)?;
        completion.status()?;
        Ok(completion.data())
    }

    /// Asks the command `opcode` on `path` through the link.
    async fn command(
        &mut self,
        opcode: NvmeCommandOpcode,
        path: &str,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        self.ask(opcode, path, offset, 0, data).await.map(drop)
    }

    /// The metadata of `path` through the `STAT` command.
    async fn stat(&mut self, path: &str) -> Result<FileMetadata> {
        let data = self.ask(Command::STAT, path, 0, 0, &[]).await?;
        let (record, _) = Record::decode(data)?;
        Ok(record.metadata())
    }

    /// Appends the entry of `path` for the request of `head`: its node and
    /// its attributes (`fuse_entry_out`).
    async fn entry(
        &mut self,
        head: Request,
        path: String,
        reply: &mut Vec<u8>,
    ) -> Result<()> {
        let metadata = self.stat(&path).await?;
        let nodeid = self.node(path);
        Self::put64(reply, &[nodeid, 0, VALID, VALID, 0]);
        Self::attr(reply, head, nodeid, metadata);
        Ok(())
    }

    /// Appends the attributes of the node `ino` of `metadata`, owned by the
    /// user of the request of `head` (`fuse_attr`).
    fn attr(
        reply: &mut Vec<u8>,
        head: Request,
        ino: u64,
        metadata: FileMetadata,
    ) {
        let FileMetadata { mode, mtime, size } = metadata;
        let (secs, nsecs) =
            (mtime.secs.cast_unsigned(), mtime.nsecs.cast_unsigned());
        Self::put64(
            reply,
            &[ino, size, size.div_ceil(BLOCK), secs, secs, secs],
        );
        Self::put32(reply, &[nsecs, nsecs, nsecs, mode, 1, head.uid, head.gid]);
        Self::put32(reply, &[0, BLOCK_SIZE, 0]);
    }

    /// Appends the 32-bit `words` in the order of the machine.
    fn put32(reply: &mut Vec<u8>, words: &[u32]) {
        for word in words {
            reply.extend_from_slice(&word.to_ne_bytes());
        }
    }

    /// Appends the 64-bit `words` in the order of the machine.
    fn put64(reply: &mut Vec<u8>, words: &[u64]) {
        for word in words {
            reply.extend_from_slice(&word.to_ne_bytes());
        }
    }

    /// The 32-bit field of `body` at `at`; a shorter body answers
    /// `InvalidData`.
    fn u32_at(body: &[u8], at: usize) -> Result<u32> {
        let Some(word) = body.get(at..).and_then(<[u8]>::first_chunk) else {
            bail!(InvalidData, "request of {} bytes", body.len());
        };
        Ok(u32::from_ne_bytes(*word))
    }

    /// The 64-bit field of `body` at `at`; a shorter body answers
    /// `InvalidData`.
    fn u64_at(body: &[u8], at: usize) -> Result<u64> {
        let Some(word) = body.get(at..).and_then(<[u8]>::first_chunk) else {
            bail!(InvalidData, "request of {} bytes", body.len());
        };
        Ok(u64::from_ne_bytes(*word))
    }

    /// The name of `body` up to its terminating zero; a name outside UTF-8
    /// answers `InvalidData`.
    fn name(body: &[u8]) -> Result<&str> {
        let name = body.split(|byte| *byte == 0).next().unwrap_or_default();
        let Ok(name) = str::from_utf8(name) else {
            bail!(InvalidData, "name outside UTF-8");
        };
        Ok(name)
    }

    /// The path of the node `id`; a node the drive has forgotten answers
    /// `NotFound`.
    fn path(&self, id: u64) -> Result<String> {
        let Some(path) = self.nodes.get(&id) else {
            bail!(NotFound, "node {id}");
        };
        Ok(path.clone())
    }

    /// The path of `name` in the directory of the node `parent`.
    fn child(&self, parent: u64, name: &str) -> Result<String> {
        let parent = self.path(parent)?;
        let parent = parent.trim_end_matches('/');
        Ok(format!("{parent}/{name}"))
    }

    /// The node of `path`, a new one when the drive holds none.
    fn node(&mut self, path: String) -> u64 {
        if let Some(id) = self.ids.get(&path) {
            return *id;
        }
        let id = self.next;
        self.next += 1;
        self.ids.insert(path.clone(), id);
        self.nodes.insert(id, path);
        id
    }

    /// Moves every node at `from` or below it under `to`.
    fn moved(&mut self, from: &str, to: &str) {
        let below = format!("{from}/");
        let moved: Vec<_> = self
            .ids
            .iter()
            .filter(|(path, _)| *path == from || path.starts_with(&below))
            .map(|(path, id)| (path.clone(), *id))
            .collect();
        for (path, id) in moved {
            self.ids.remove(&path);
            let path = format!("{to}{}", &path[from.len()..]);
            self.ids.insert(path.clone(), id);
            self.nodes.insert(id, path);
        }
    }

    /// Forgets the nodes of a `FORGET` or `BATCH_FORGET` request; the root
    /// stays.
    fn forget(&mut self, head: Request, body: &[u8]) {
        let forgotten = match head.opcode {
            FORGET => Vec::from([head.nodeid]),
            BATCH_FORGET => body
                .get(at::NODES..)
                .unwrap_or_default()
                .as_chunks::<FORGET_ONE>()
                .0
                .iter()
                .filter_map(|node| Self::u64_at(node, 0).ok())
                .collect(),
            _ => Vec::new(),
        };
        for id in forgotten {
            if id == ROOT {
                continue;
            }
            if let Some(path) = self.nodes.remove(&id)
                && self.ids.get(&path) == Some(&id)
            {
                self.ids.remove(&path);
            }
        }
    }
}

#[cfg(test)]
mod cases {
    use alloc::{format, vec::Vec};
    use core::{net::SocketAddr, pin::pin};

    use wasm_direct_core::{
        RuntimeBuilder, builtins,
        default::TryDefault,
        error::ErrorKind,
        fd::AsRawFd,
        fs::{DIR_MODE, File, FileOptions},
        futures::{StreamExt, future::join},
        path::PathBuf,
        result::Result,
    };
    use wasm_direct_fs_websocket::controller::Controller;
    use wasm_direct_http::{
        HttpHandle, HttpResponse, HttpRoutePattern, HttpServer,
        StaticHttpRouter, WebSocketFrame,
    };

    use super::Fuse;
    use crate::link::Link;

    /// The mount point of the case.
    const POINT: &str = ".fuse-case-point";

    /// The resource of the case on its controller.
    const RESOURCE: &str = ".fuse-case";

    /// The local file whose bytes the case splices into the drive and back.
    const SEED: &str = ".fuse-case-seed";

    /// Serves one mount the way `Mount` of the controller does: each binary
    /// message one command that `Controller` answers.
    async fn controller(handle: HttpHandle) -> Result<HttpResponse> {
        let mut socket = handle.upgrade_ws().await?;
        {
            let (frames, sender) = socket.split();
            let mut frames = pin!(frames);
            let mut completion = Vec::new();
            while let Some(frame) = frames.next().await {
                completion.clear();
                Controller::answer(&frame.bytes(), &mut completion).await?;
                sender.send(WebSocketFrame::new(0x2, &completion)).await?;
            }
        }
        socket.close().await
    }

    /// The file works of a user under the mount point, each an io_uring entry
    /// that the kernel runs in its own worker beside the drive: a directory,
    /// a file made, the bytes of `SEED` spliced into it and spliced back
    /// behind them through `copy_piped` of wasm-direct-core, a stat of it,
    /// its removal, a stat of the removed name and the removal of the
    /// directory; answers the bytes of `SEED`, the size of the stat and the
    /// kind of the last stat. A read or write entry of a FUSE file first
    /// polls it on the submitting thread (`io_file_supports_nowait` of the
    /// kernel, `fuse_file_poll` sends `FUSE_POLL`), and the rename and the
    /// listing of the io_uring kind run on that thread (core
    /// edma/io_uring/fs.rs:173-190, fs_stream.rs:7-18), so the drive answers
    /// those to a user of a process of its own, the run of `Mount`.
    async fn user() -> Result<(Vec<u8>, u64, ErrorKind)> {
        let at = |name: &str| PathBuf::try_from(format!("{POINT}/{name}"));
        let seed = PathBuf::try_from(SEED)?;
        let file = File::create(&seed, false).await?;
        file.write_to(0, b"pond").await?;
        file.close().await?;
        builtins::fs::mkdir(&at("d")?, DIR_MODE, false).await?;
        let options = FileOptions::default().create().read_write();
        let drive = builtins::fs::open_file(&at("d/a")?, options).await?;
        let local = builtins::fs::open_file(&seed, options).await?;
        let (fd, local_fd) = (drive.as_raw_fd(), local.as_raw_fd());
        builtins::pipe::copy_piped(local_fd, 0, fd, 0, 4).await?;
        builtins::pipe::copy_piped(fd, 0, local_fd, 4, 4).await?;
        drive.close().await?;
        local.close().await?;
        let file =
            File::open(&seed, FileOptions::default().read_only()).await?;
        let mut read = Vec::new();
        file.read_buf(&mut read, 0, 16).await?;
        file.close().await?;
        let size = builtins::fs::statx(&at("d/a")?).await?.size;
        builtins::fs::unlink(&at("d/a")?).await?;
        let absent = builtins::fs::statx(&at("d/a")?).await.unwrap_err();
        builtins::fs::rmdir(&at("d")?).await?;
        builtins::fs::unlink(&seed).await?;
        Ok((read, size, *absent.kind()))
    }

    /// A drive of the case resource over its link to a controller of the
    /// case: under the mount point a directory and a file come to be, a write
    /// lands, a read answers its bytes behind the seed, a stat names its
    /// size, a stat of the removed name answers `NotFound`, both leave, and
    /// the unmount ends the drive. The case mounts, so it runs as root.
    #[test]
    fn a_drive_over_its_link() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], 17_331));
        runtime.block_on(async {
            for directory in [RESOURCE, POINT] {
                let directory = PathBuf::try_from(directory).unwrap();
                builtins::fs::mkdir(&directory, DIR_MODE, false)
                    .await
                    .unwrap();
            }
            let router = StaticHttpRouter::<&str>::default();
            let mut server = HttpServer::bind_with_router(address, 8, router)
                .await
                .unwrap();
            let route = HttpRoutePattern::from_static("^/v1/mount$");
            server.register("^/v1/mount$", route, || Some(controller));
            let server = async move {
                let fd = server.accept().await?.unwrap();
                server.handle_raw_once(fd.as_raw_fd()).await;
                fd.close().await?;
                server.close().await
            };
            let drive = async {
                let link = Link::open(address).await?;
                let fuse = Fuse::mount(link, RESOURCE, POINT).await?;
                let used = async {
                    let used = user().await;
                    Fuse::unmount(POINT).and(used)
                };
                let (served, used) = join(fuse.serve(), used).await;
                served.and(used)
            };
            let (server, used) = join(server, drive).await;
            for directory in [POINT, RESOURCE] {
                let directory = PathBuf::try_from(directory).unwrap();
                builtins::fs::rmdir(&directory).await.unwrap();
            }
            server.unwrap();
            let (read, size, absent) = used.unwrap();
            assert_eq!(read, b"pondpond");
            assert_eq!(size, 4);
            assert_eq!(absent, ErrorKind::NotFound);
        })
    }
}
