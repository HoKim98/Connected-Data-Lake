//! The FUSE drive of a mount on Linux.

mod consts;

use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::{future, pin::pin, str};

use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind, bail},
    fd::{AsRawFd, OwnedFd, RawFd},
    fs::{FileMetadata, FileOptions},
    future::spawn_local,
    futures::{
        FutureExt,
        future::{Either, select},
    },
    path::PathBuf,
    primitive::{ShortPrimitive, SplitPrimitive, U64Primitive},
    result::Result,
    serde::{BytesDeserialize, BytesSerialize},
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
    DIRENT, DIRENT_ALIGN, EIO, ENOSYS, FATTR_GID, FATTR_MODE, FATTR_MTIME,
    FATTR_SIZE, FATTR_UID, FAULTS, FLAGS, FLUSH, FORGET, FORGET_ONE, FSTYPE,
    FSYNC, FSYNCDIR, GETATTR, GROUP, HAND, INIT, INIT_FLAGS, INIT_OUT,
    INTERRUPT, KIND_SHIFT, LINK, LOOKUP, MAJOR, MAX_WRITE, MINOR, MKDIR, MKNOD,
    MNT_DETACH, MNT_FORCE, MODE_BITS, NAME_LENGTH, OPEN, OPEN_OUT, OPENDIR,
    OPTIONS, OUT_HEADER, READ, READDIR, READLINK, RELEASE, RELEASEDIR, RENAME,
    RIGHTS, RMDIR, ROOT, SETATTR, SOURCE, STATFS, STATFS_OUT, SYMLINK, TARGET,
    UNKNOWN_INO, UNLINK, USER, VALID, WRITE, at,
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
/// path of the resource its lookup found, and each open directory holds the
/// one listing its pass of `READDIR` reads. The drive gives every user every
/// right, and each entry a user makes stands at the resource with that user
/// as its owner and the rights that user asked. While no work comes the one
/// read of /dev/fuse waits in the eDMA
/// kind of wasm-direct-core, so a drive at rest spends zero CPU, and the
/// unmount ends that read, so the drive ends by itself.
pub struct Fuse {
    device: OwnedFd,
    link: Link,
    message: Vec<u8>,
    answer: Vec<u8>,
    point: String,
    nodes: BTreeMap<u64, String>,
    ids: BTreeMap<String, u64>,
    listings: BTreeMap<u64, Vec<u8>>,
    next: u64,
}

impl AsRawFd for Fuse {
    /// The descriptor of /dev/fuse the drive reads and writes.
    fn as_raw_fd(&self) -> RawFd {
        self.device.as_raw_fd()
    }
}

impl Fuse {
    /// Opens /dev/fuse and mounts the resource `root` of the controller
    /// behind `link` at the directory `point` for the user and the group
    /// `owner`; a mount the kernel declines answers its error after the
    /// device and the link close.
    pub async fn mount(
        link: Link,
        root: &str,
        point: &str,
        owner: [u32; 2],
    ) -> Result<Self> {
        let device = match Self::attach(point, owner).await {
            Ok(device) => device,
            Err(error) => return link.close().await.and(Err(error)),
        };
        let nodes = BTreeMap::from([(ROOT, root.to_string())]);
        let ids = BTreeMap::from([(root.to_string(), ROOT)]);
        let (message, answer) = (Vec::new(), Vec::new());
        Ok(Self {
            device,
            link,
            message,
            answer,
            point: point.to_string(),
            nodes,
            ids,
            listings: BTreeMap::new(),
            next: ROOT + 1,
        })
    }

    /// Opens /dev/fuse and attaches it to the directory `point` for the user
    /// and the group `owner`, whose `fusermount3 -u` unmounts it; a mount
    /// the kernel declines answers its error after the device closes.
    async fn attach(point: &str, [user, group]: [u32; 2]) -> Result<OwnedFd> {
        let target = PathBuf::try_from(point)?;
        let device = PathBuf::try_from(DEVICE)?;
        let options = FileOptions::default().read_write();
        let device = builtins::fs::open_file(&device, options).await?;
        let fd = device.as_raw_fd();
        let data = format!("{OPTIONS}{fd}{USER}{user}{GROUP}{group}");
        let mounted = PathBuf::try_from(data).and_then(|data| {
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
                return Err(Error::last_os_error());
            }
            Ok(())
        });
        match mounted {
            Ok(()) => Ok(device),
            Err(error) => device.close().await.and(Err(error)),
        }
    }

    /// Aborts the session of the drive at `point` and detaches it, so the
    /// read of its `serve` ends at once, also while a process holds a file or
    /// its working directory there.
    pub fn unmount(point: &str) -> Result<()> {
        let target = PathBuf::try_from(point)?;
        let flags = MNT_FORCE | MNT_DETACH;
        // SAFETY: `target` names a C string that lives past the call.
        if unsafe { umount2(target.as_ptr(), flags) } != 0 {
            return Err(Error::last_os_error());
        }
        Ok(())
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    /// Takes the device of a mounted drive from the owner before it with the
    /// state `hand` answered there, its mount point and the nodes the kernel
    /// names, and serves it through `link`; the kernel keeps every request
    /// that came between the two owners in its queue, so each one reaches
    /// this owner.
    pub async fn adopt(
        device: OwnedFd,
        state: &[u8],
        link: Link,
    ) -> Result<Self> {
        let (next, point, nodes): (u64, String, BTreeMap<u64, String>) =
            match state.parse_json_bytes().await {
                Ok(state) => state,
                Err(error) => return link.close().await.and(Err(error)),
            };
        let ids = nodes.iter().map(|(id, path)| (path.clone(), *id));
        let ids = ids.collect();
        let (message, answer) = (Vec::new(), Vec::new());
        Ok(Self {
            device,
            link,
            message,
            answer,
            point,
            nodes,
            ids,
            listings: BTreeMap::new(),
            next,
        })
    }

    /// Answers each request of the kernel until the unmount ends the read of
    /// /dev/fuse, then closes the device and the link.
    pub async fn serve(self) -> Result<()> {
        self.hand(future::pending()).await.map(drop)
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    /// Answers each request of the kernel until the unmount ends the read of
    /// /dev/fuse, then closes the device and the link and answers `None`;
    /// once `hand` completes, the drive answers the request its read in
    /// flight takes, which comes at once since the drive asks the lookup of
    /// `HAND` under its mount point in a work of its own, so no request
    /// stands read and unanswered, and then closes the link and answers the
    /// open device beside the state of its mount point and nodes, for
    /// `adopt` in the owner that follows.
    pub async fn hand(
        mut self,
        hand: impl Future<Output = ()>,
    ) -> Result<Option<(OwnedFd, Vec<u8>)>> {
        let fd = self.device.as_raw_fd();
        let mut request = Vec::new();
        let mut reply = Vec::new();
        let mut written = Ok(());
        let mut hand = pin!(hand.fuse());
        let mut handed = false;
        loop {
            // Each read of /dev/fuse answers one request, so the read
            // completes at its first progress (`nonblock`, core
            // edma/io_uring/io.rs:156); a full read would wait for `BUFFER`
            // bytes of later requests.
            let read = builtins::pipe::read(fd, &mut request, BUFFER, true);
            let read = match handed {
                true => read.await,
                false => match select(pin!(read), hand.as_mut()).await {
                    Either::Left((read, _)) => read,
                    Either::Right(((), read)) => {
                        handed = true;
                        let asked = format!("{}/{HAND}", self.point);
                        if let Ok(asked) = PathBuf::try_from(asked) {
                            // The answer, `NotFound` for a name that stands
                            // nowhere, names nothing the drive needs: the
                            // request the lookup makes wakes the read.
                            spawn_local(async move {
                                builtins::fs::statx(&asked).await.map(drop)
                            });
                        }
                        read.await
                    }
                },
            };
            if read.is_err() {
                break;
            }
            let body = request.get(at::BODY..).unwrap_or_default();
            if let Ok(head) = Self::head(&request) {
                if [FORGET, BATCH_FORGET, INTERRUPT].contains(&head.opcode) {
                    self.forget(head, body);
                } else {
                    reply.clear();
                    reply.resize(OUT_HEADER, 0);
                    let error = match self.answer(head, body, &mut reply).await
                    {
                        Ok(errno) => -errno,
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
            if handed {
                let state = (self.next, &self.point, &self.nodes);
                let state = state.to_json_bytes().await;
                let closed = self.link.close().await;
                return match closed.and(state) {
                    Ok(state) => Ok(Some((self.device, state))),
                    Err(error) => self.device.close().await.and(Err(error)),
                };
            }
            request.clear();
        }
        let closed = self.device.close().await;
        written
            .and(closed)
            .and(self.link.close().await)
            .map(|()| None)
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

    // 교시: "Linux 에서는 gvfs 를 우선 사용하되 없으면 /run (root) 혹은
    // /run/user/<uid> (user) 등에서 적절한 하위 디렉토리 구성을 하여
    // 마운트하라." and "사용자는 컨트롤러를 설치하는 것으로, 해당 PC 의 모든
    // 권한을 제공하는 것에 동의한 것이다."
    /// The owner of each entry the request of `head` makes, the user who
    /// asked it in the high half and that user's group in the low half, so
    /// the entry stands at the resource as that user's own.
    fn owner(head: Request) -> u64 {
        u64::from_halves(head.uid, head.gid)
    }

    /// The length of `bytes` bytes in a field of 32 bits: every answer of the
    /// drive stays within `BUFFER`.
    fn length(bytes: usize) -> u32 {
        u32::try_from(bytes).unwrap_or(u32::MAX)
    }

    /// Answers the request of `head` with its `body` after the head in
    /// `reply`, each file work one command of the link, and names the errno
    /// of the answer: zero for a work of the drive, `ENOSYS` for a work the
    /// kernel takes.
    async fn answer(
        &mut self,
        head: Request,
        body: &[u8],
        reply: &mut Vec<u8>,
    ) -> Result<i32> {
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
                let valid = match head.opcode {
                    SETATTR => Self::u32_at(body, 0)?,
                    _ => 0,
                };
                if valid & FATTR_SIZE != 0 {
                    let size = Self::u64_at(body, at::SETATTR_SIZE)?;
                    self.command(Command::RESIZE, &path, size, &[]).await?;
                }
                if valid & FATTR_MTIME != 0 {
                    let secs = Self::u64_at(body, at::SETATTR_MTIME)?;
                    let nsecs = Self::u32_at(body, at::SETATTR_MTIMENSEC)?;
                    self.ask(Command::TIMES, &path, secs, nsecs, &[]).await?;
                }
                if valid & (FATTR_UID | FATTR_GID) != 0 {
                    let user = match valid & FATTR_UID {
                        0 => u32::MAX,
                        _ => Self::u32_at(body, at::SETATTR_UID)?,
                    };
                    let group = match valid & FATTR_GID {
                        0 => u32::MAX,
                        _ => Self::u32_at(body, at::SETATTR_GID)?,
                    };
                    let owner = u64::from_halves(user, group);
                    self.ask(Command::OWNER, &path, owner, head.uid, &[])
                        .await?;
                }
                if valid & FATTR_MODE != 0 {
                    let mode =
                        Self::u32_at(body, at::SETATTR_MODE)? & MODE_BITS;
                    self.ask(
                        Command::MODE,
                        &path,
                        Self::owner(head),
                        mode,
                        &[],
                    )
                    .await?;
                }
                let stat = self.stat(&path).await?;
                Self::put64(reply, &[VALID, 0]);
                Self::attr(reply, head, head.nodeid, stat);
            }
            MKDIR | MKNOD | CREATE => {
                let (opcode, name, mode) = match head.opcode {
                    MKDIR => (Command::DIRECTORY, at::NAME_MKDIR, 0),
                    MKNOD => (Command::NODE, at::NAME_MKNOD, 0),
                    _ => (Command::CREATE, at::NAME_CREATE, at::MODE_CREATE),
                };
                let mode = Self::u32_at(body, mode)?;
                let name = body.get(name..).unwrap_or_default();
                let path = self.child(head.nodeid, Self::name(name)?)?;
                self.ask(opcode, &path, Self::owner(head), mode, &[])
                    .await?;
                self.entry(head, path, reply).await?;
                if head.opcode == CREATE {
                    reply.resize(reply.len() + OPEN_OUT, 0);
                }
            }
            LINK => {
                let name = body.get(at::NAME_LINK..).unwrap_or_default();
                let path = self.child(head.nodeid, Self::name(name)?)?;
                let from = self.path(Self::u64_at(body, 0)?)?;
                self.command(Command::LINK, &from, 0, path.as_bytes())
                    .await?;
                self.entry(head, path, reply).await?;
            }
            SYMLINK => {
                let name = Self::name(body)?;
                let target = body.get(name.len() + 1..).unwrap_or_default();
                let target = Self::name(target)?;
                let path = self.child(head.nodeid, name)?;
                let owner = Self::owner(head);
                self.command(Command::SYMLINK, &path, owner, target.as_bytes())
                    .await?;
                self.entry(head, path, reply).await?;
            }
            READLINK => {
                let path = self.path(head.nodeid)?;
                let target =
                    self.ask(Command::READLINK, &path, 0, 0, &[]).await?;
                reply.extend_from_slice(target.get(..TARGET).unwrap_or(target));
            }
            UNLINK | RMDIR => {
                let path = self.child(head.nodeid, Self::name(body)?)?;
                self.command(Command::REMOVE, &path, 0, &[]).await?;
            }
            RENAME => {
                let names = body.get(at::NAME_RENAME..).unwrap_or_default();
                let from = Self::name(names)?;
                let to = names.get(from.len() + 1..).unwrap_or_default();
                let to = self.child(Self::u64_at(body, 0)?, Self::name(to)?)?;
                let from = self.child(head.nodeid, from)?;
                self.command(Command::RENAME, &from, 0, to.as_bytes())
                    .await?;
                self.moved(&from, &to);
            }
            OPEN => reply.resize(reply.len() + OPEN_OUT, 0),
            OPENDIR => {
                let start = reply.len();
                Self::put64(reply, &[self.next]);
                self.next += 1;
                reply.resize(start + OPEN_OUT, 0);
            }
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
                let handle = Self::u64_at(body, 0)?;
                let offset = Self::u64_at(body, at::OFFSET)?;
                let size =
                    Self::u32_at(body, at::SIZE)?.to_usize() + OUT_HEADER;
                // The first `READDIR` of a pass lists the directory once and
                // every later one of the pass reads that listing, so each
                // entry neither added nor removed since the pass began
                // answers once (readdir(3)).
                if offset == 0 || !self.listings.contains_key(&handle) {
                    let path = self.path(head.nodeid)?;
                    let listed =
                        self.ask(Command::LIST, &path, 0, 0, &[]).await?;
                    let listed = listed.to_vec();
                    self.listings.insert(handle, listed);
                }
                let listing = self.listings.get(&handle);
                let mut records =
                    listing.map(Vec::as_slice).unwrap_or_default();
                let mut index = 0;
                while !records.is_empty() {
                    let (record, rest) = Record::decode(records)?;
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
            RELEASEDIR => {
                self.listings.remove(&Self::u64_at(body, 0)?);
            }
            ACCESS | FLUSH | FSYNCDIR | RELEASE => {}
            // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각
            // 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고,
            // 모든 권한을 가져야 한다고 했을텐데? 그 어떤 거부, 대기, 금지,
            // 미지원, 권한부족 따위가 코드 수준에서 존재할 수 없다."
            // The kernel takes the work of every other request itself once
            // the drive answers `ENOSYS`, and asks that request no more:
            // `POLL` answers every file ready, `LSEEK` seeks through the
            // size, `COPY_FILE_RANGE` copies through `READ` and `WRITE`,
            // `RENAME2` answers `EINVAL` and its caller renames, `STATX`
            // reads through `GETATTR`, and `FALLOCATE`, the extended
            // attributes, `IOCTL` and `TMPFILE` answer the `EOPNOTSUPP` or
            // `ENOTTY` of a file system without them.
            _ => return Ok(ENOSYS),
        }
        Ok(0)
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

    /// The metadata and the owner of `path` through the `STAT` command.
    async fn stat(&mut self, path: &str) -> Result<(FileMetadata, u64)> {
        let data = self.ask(Command::STAT, path, 0, 0, &[]).await?;
        let (record, _) = Record::decode(data)?;
        Ok((record.metadata(), record.owner()))
    }

    /// Appends the entry of `path` for the request of `head`: its node and
    /// its attributes (`fuse_entry_out`).
    async fn entry(
        &mut self,
        head: Request,
        path: String,
        reply: &mut Vec<u8>,
    ) -> Result<()> {
        let stat = self.stat(&path).await?;
        let nodeid = self.node(path);
        Self::put64(reply, &[nodeid, 0, VALID, VALID, 0]);
        Self::attr(reply, head, nodeid, stat);
        Ok(())
    }

    // 교시: "그 어떤 거부, 대기, 금지, 미지원, 권한부족 따위가 코드 수준에서
    // 존재할 수 없다."
    /// Appends the attributes of the node `ino` of `metadata` with the owner,
    /// the group and the mode the volume holds for it (`fuse_attr`), so the
    /// kernel checks each request against them under `default_permissions`;
    /// the entry of a volume that names no owner, `u32::MAX` in both halves,
    /// stands owned by the user of the request of `head` with every right.
    fn attr(
        reply: &mut Vec<u8>,
        head: Request,
        ino: u64,
        (metadata, owner): (FileMetadata, u64),
    ) {
        let FileMetadata { mode, mtime, size } = metadata;
        let (secs, nsecs) =
            (mtime.secs.cast_unsigned(), mtime.nsecs.cast_unsigned());
        Self::put64(
            reply,
            &[ino, size, size.div_ceil(BLOCK), secs, secs, secs],
        );
        let (user, group, mode) = match (owner.high_half(), owner.low_half()) {
            (u32::MAX, u32::MAX) => (head.uid, head.gid, mode | RIGHTS),
            (user, group) => (user, group, mode),
        };
        Self::put32(reply, &[nsecs, nsecs, nsecs, mode, 1, user, group]);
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
        fs::{DIR_MODE, File, FileMetadata, FileOptions},
        futures::{StreamExt, future::join},
        path::PathBuf,
        result::Result,
    };
    use wasm_direct_fs_websocket::controller::Controller;
    use wasm_direct_http::{
        HttpHandle, HttpResponse, HttpRoutePattern, HttpServer,
        StaticHttpRouter, WebSocketFrame,
    };

    use crate::link::Link;

    use super::Fuse;

    /// The user and the group of the drive of the case: the superuser, whom
    /// the case runs as.
    const OWNER: [u32; 2] = [0, 0];

    /// The mount point of the case.
    const POINT: &str = ".fuse-case-point";

    /// The resource of the case on its controller.
    const RESOURCE: &str = ".fuse-case";

    /// The local file whose bytes the case splices into the drive and back.
    const SEED: &str = ".fuse-case-seed";
    /// The mount point of the case of a drive handed to another owner.
    const HAND_POINT: &str = ".fuse-hand-point";
    /// The resource of the case of a drive handed to another owner.
    const HANDED: &str = ".fuse-hand";

    /// Serves one mount the way `Mount` of the controller does: each binary
    /// message one command that `Controller` answers.
    async fn controller(handle: HttpHandle) -> Result<HttpResponse> {
        let mut socket = handle.upgrade_ws().await?;
        {
            let (frames, sender) = socket.split();
            let mut frames = pin!(frames);
            let mut completion = Vec::new();
            let same = async |path: PathBuf| -> Result<PathBuf> { Ok(path) };
            while let Some(frame) = frames.next().await {
                completion.clear();
                let bytes = frame.bytes();
                Controller::answer(&bytes, &mut completion, &same).await?;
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
    /// directory; answers the bytes of `SEED`, the stat of the file with the
    /// mode of its volume entry taken out of its mode, and the kind of the
    /// last stat. A read or write entry of a FUSE file first
    /// polls it on the submitting thread (`io_file_supports_nowait` of the
    /// kernel, `fuse_file_poll` sends `FUSE_POLL`), and the rename and the
    /// listing of the io_uring kind run on that thread (core
    /// edma/io_uring/fs.rs:173-190, fs_stream.rs:7-18), so the drive answers
    /// those to a user of a process of its own, the run of `Mount`.
    async fn user() -> Result<(Vec<u8>, FileMetadata, ErrorKind)> {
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
        let mut stat = builtins::fs::statx(&at("d/a")?).await?;
        let volume = PathBuf::try_from(format!("{RESOURCE}/d/a"))?;
        stat.mode ^= builtins::fs::statx(&volume).await?.mode;
        builtins::fs::unlink(&at("d/a")?).await?;
        let absent = builtins::fs::statx(&at("d/a")?).await.unwrap_err();
        builtins::fs::rmdir(&at("d")?).await?;
        builtins::fs::unlink(&seed).await?;
        Ok((read, stat, *absent.kind()))
    }

    /// A drive of the case resource over its link to a controller of the
    /// case: under the mount point a directory and a file come to be, a write
    /// lands, a read answers its bytes behind the seed, a stat names its
    /// size and the very mode its volume entry holds, a stat of the removed
    /// name answers `NotFound`,
    /// both leave, and the unmount ends the drive. The case mounts, so it runs
    /// as root.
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
                let fuse = Fuse::mount(link, RESOURCE, POINT, OWNER).await?;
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
            let (read, stat, absent) = used.unwrap();
            assert_eq!(read, b"pondpond");
            assert_eq!(stat.size, 4);
            assert_eq!(stat.mode, 0);
            assert_eq!(absent, ErrorKind::NotFound);
        })
    }

    /// A drive handed to another owner of its device: a directory comes to
    /// be under the mount point, `hand` then answers the device and the
    /// state of its mount point and nodes once it answered the request its
    /// own lookup of `HAND` woke, `adopt` serves that device through a second
    /// link, a directory inside the first one comes to be at the resource
    /// through the node the kernel kept, both leave, and the unmount ends
    /// the drive. The case mounts, so it runs as root.
    #[test]
    fn a_drive_handed_to_another_owner() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], 17_334));
        let at = |name: &str| {
            PathBuf::try_from(format!("{HAND_POINT}/{name}")).unwrap()
        };
        runtime.block_on(async {
            for directory in [HANDED, HAND_POINT] {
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
                for _ in 0..2 {
                    let fd = server.accept().await?.unwrap();
                    server.handle_raw_once(fd.as_raw_fd()).await;
                    fd.close().await?;
                }
                server.close().await
            };
            let drive = async {
                let link = Link::open(address).await?;
                let fuse = Fuse::mount(link, HANDED, HAND_POINT, OWNER).await?;
                let made = async {
                    let d = at("d");
                    builtins::fs::mkdir(&d, DIR_MODE, false).await.unwrap();
                };
                let (device, state) = fuse.hand(made).await?.unwrap();
                let link = Link::open(address).await?;
                let fuse = Fuse::adopt(device, &state, link).await?;
                let used = async {
                    builtins::fs::mkdir(&at("d/f"), DIR_MODE, false).await?;
                    let resource = format!("{HANDED}/d/f");
                    let resource = PathBuf::try_from(resource)?;
                    let made = builtins::fs::statx(&resource).await;
                    builtins::fs::rmdir(&at("d/f")).await?;
                    builtins::fs::rmdir(&at("d")).await?;
                    Fuse::unmount(HAND_POINT).and(made)
                };
                let (served, made) = join(fuse.serve(), used).await;
                served.and(made)
            };
            let (server, made) = join(server, drive).await;
            for directory in [HAND_POINT, HANDED] {
                let directory = PathBuf::try_from(directory).unwrap();
                builtins::fs::rmdir(&directory).await.unwrap();
            }
            server.unwrap();
            made.unwrap();
        })
    }
}
