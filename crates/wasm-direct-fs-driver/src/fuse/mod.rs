//! The FUSE drive of a mount on Linux and macOS.

mod consts;
#[cfg(target_os = "macos")]
mod darwin;

use alloc::{
    collections::{BTreeMap, VecDeque},
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::{future, mem, pin::pin, str, task::Poll};

use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind, bail},
    fd::{AsRawFd, OwnedFd, RawFd},
    fs::{FileMetadata, FileOptions},
    futures::{FutureExt, future::FusedFuture},
    path::PathBuf,
    pipe::TypedPipe2,
    primitive::{ShortPrimitive, SplitPrimitive, U64Primitive},
    result::Result,
    serde::{BytesDeserialize, BytesSerialize},
    sys::device::nvme::squeue::NvmeCommandOpcode,
};
use wasm_direct_fs_websocket::{
    command::Command, completion::Completion, record::Record, space::Space,
};

use crate::link::Link;
#[cfg(target_os = "linux")]
use crate::os::linux::{mount, umount2};

use self::consts::{
    ACCESS, BACKGROUND, BACKING, BATCH_FORGET, BLOCK, BLOCK_SIZE, BUFFER, CID,
    CREATE, DIRENT, DIRENT_ALIGN, EIO, ENOSYS, FATTR_GID, FATTR_MODE,
    FATTR_MTIME, FATTR_SIZE, FATTR_UID, FAULTS, FLAGS, FLUSH, FORGET,
    FORGET_ONE, FSTYPE, FSYNC, FSYNCDIR, GETATTR, GROUP, HAND, INIT,
    INIT_FLAGS, INIT_OUT, INPLACE, INTERRUPT, KIND_SHIFT, LINK, LOOKUP, MAJOR,
    MAX_PAGES, MAX_WRITE, MINOR, MKDIR, MKNOD, MNT_DETACH, MNT_FORCE,
    MODE_BITS, MOUNTINFO, NAME_LENGTH, OPEN, OPEN_OUT, OPENDIR, OPTIONS,
    OUT_HEADER, PAGE, PART, PIPE, READ, READAHEAD, READDIR, READLINK, RELEASE,
    RELEASEDIR, RENAME, RIGHTS, RMDIR, ROOM, ROOT, SETATTR, SOURCE, STATFS,
    STATFS_OUT, STREAM, SYMLINK, TARGET, UNKNOWN_INO, UNLINK, USER, VALID,
    WRITE, at,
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

/// What wakes the drive in its loop over the requests of the kernel.
#[derive(Debug)]
#[cfg(target_os = "linux")]
enum Event {
    /// The owner hands the drive to the owner that follows.
    Hand,
    /// The lookup of `HAND` answered.
    Asked,
    /// The link answered the oldest `READ` or `WRITE` in flight: the buffer of
    /// the answer and the outcome of its receive, whether the reply of a
    /// `READ` left through the pipe.
    Received((Vec<u8>, Result<bool>)),
    /// The read of /dev/fuse ended: the buffer of the request and the outcome
    /// of the read.
    Read((Vec<u8>, Result<u64>)),
    /// The write of the reply of an answer to /dev/fuse ended: the buffer of
    /// the reply and the outcome of the write.
    Written((Vec<u8>, Result<()>)),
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
/// submission and reaps its completion, each `READ` and `WRITE` submitted ahead
/// of the answers in flight before it. Each node of the kernel names the
/// path of the resource its lookup found, and each open directory holds the
/// one listing its pass of `READDIR` reads. The drive gives every user every
/// right, and each entry a user makes stands at the resource with that user
/// as its owner and the rights that user asked. While no work comes the one
/// read of /dev/fuse waits in the eDMA
/// kind of wasm-direct-core, so a drive at rest spends zero CPU, and the
/// unmount ends that read, so the drive ends by itself.
pub struct Fuse {
    #[cfg(target_os = "linux")]
    device: OwnedFd,
    link: Link,
    message: Vec<u8>,
    answer: Vec<u8>,
    #[cfg(target_os = "linux")]
    point: String,
    nodes: BTreeMap<u64, String>,
    ids: BTreeMap<String, u64>,
    listings: BTreeMap<u64, Vec<u8>>,
    next: u64,
}

#[cfg(target_os = "linux")]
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
    #[cfg(target_os = "linux")]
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
    /// and the group `owner`, whose `fusermount3 -u` unmounts it, with its
    /// backing device widened; a mount the kernel declines answers its error
    /// after the device closes.
    #[cfg(target_os = "linux")]
    async fn attach(point: &str, [user, group]: [u32; 2]) -> Result<OwnedFd> {
        let target = PathBuf::try_from(point)?;
        let device = Self::open_device().await?;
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
        let mounted = match mounted {
            Ok(()) => match Self::widen(point).await {
                Ok(()) => Ok(()),
                Err(error) => Self::unmount(point).and(Err(error)),
            },
            error => error,
        };
        match mounted {
            Ok(()) => Ok(device),
            Err(error) => device.close().await.and(Err(error)),
        }
    }

    /// Reads the mount table of the current process.
    #[cfg(target_os = "linux")]
    async fn mount_table() -> Result<String> {
        let options = FileOptions::default().read_only();
        let path = PathBuf::try_from(MOUNTINFO)?;
        let file = builtins::fs::open_file(&path, options).await?;
        let (fd, mut lines, mut offset) = (file.as_raw_fd(), Vec::new(), 0);
        let read = loop {
            match builtins::pipe::pread(fd, offset, &mut lines, PAGE, false)
                .await
            {
                Ok(0) => break Ok(()),
                Ok(read) => offset += read.to_i64(),
                Err(error) => break Err(error),
            }
        };
        file.close().await?;
        read?;
        Ok(String::from_utf8(lines)?)
    }

    /// Finds the FUSE device on a device filesystem or a device bind mount.
    #[cfg(target_os = "linux")]
    fn device_paths(table: &str) -> impl Iterator<Item = String> + '_ {
        table.lines().filter_map(|line| {
            let (mount, filesystem) = line.split_once(" - ")?;
            if !matches!(
                filesystem.split_ascii_whitespace().next()?,
                "devtmpfs" | "tmpfs"
            ) {
                return None;
            }
            let mut fields = mount.split_ascii_whitespace().skip(3);
            let root = fields.next()?;
            let directory = Self::mount_directory(fields.next()?);
            if fields.next()?.split(',').any(|flag| flag == "nodev") {
                return None;
            }
            match root {
                "/" => {
                    Some(format!("{}/fuse", directory.trim_end_matches('/')))
                }
                "/fuse" => Some(directory),
                _ => None,
            }
        })
    }

    /// Checks whether an inherited descriptor points to a FUSE device
    /// exposed in the current mount namespace.
    #[cfg(target_os = "linux")]
    pub async fn is_inherited_device(fd: RawFd) -> Result<bool> {
        let table = Self::mount_table().await?;
        let proc_mounts = table.lines().filter_map(|line| {
            let (mount, filesystem) = line.split_once(" - ")?;
            if filesystem.split_ascii_whitespace().next()? != "proc" {
                return None;
            }
            let mut fields = mount.split_ascii_whitespace().skip(3);
            if fields.next()? != "/" {
                return None;
            }
            fields.next().map(Self::mount_directory)
        });
        for procfs in proc_mounts {
            let path = PathBuf::try_from(format!(
                "{}/self/fd/{fd}",
                procfs.trim_end_matches('/')
            ))?;
            if let Ok(target) = builtins::fs::read_link(&path).await {
                return Ok(Self::device_paths(&table)
                    .any(|candidate| &**target == candidate.as_str())
                    && builtins::fs::statx(&target)
                        .await
                        .is_ok_and(|metadata| {
                            matches!(
                                metadata.ty(),
                                wasm_direct_core::fs::FileType::CharDevice
                            )
                        }));
            }
        }
        Ok(false)
    }

    #[cfg(target_os = "linux")]
    async fn open_device() -> Result<OwnedFd> {
        use wasm_direct_core::fs::FileType;

        let table = Self::mount_table().await?;
        let mut failure = None;
        for candidate in Self::device_paths(&table) {
            let path = PathBuf::try_from(candidate)?;
            match builtins::fs::statx(&path).await {
                Ok(metadata)
                    if matches!(metadata.ty(), FileType::CharDevice) => {}
                Ok(_) => continue,
                Err(error) if *error.kind() == ErrorKind::NotFound => continue,
                Err(error) => {
                    failure.get_or_insert(error);
                    continue;
                }
            }
            let options = FileOptions::default().read_write();
            match builtins::fs::open_file(&path, options).await {
                Ok(device) => return Ok(device),
                Err(error) => {
                    failure.get_or_insert(error);
                }
            }
        }
        Err(failure.unwrap_or_else(|| ErrorKind::NotFound.into()))
    }

    /// Widens the backing device of the drive at `point`: its share of the
    /// dirty pages of the system to the whole, each file of `BACKING` under
    /// the directory named by the device numbers of the newest line of
    /// `/proc/self/mountinfo` whose mount point ends in `point` at a
    /// component (the kernel names a relative `point` under the working
    /// directory), read through eDMA reads of a page each and written
    /// through one eDMA write each.
    #[cfg(target_os = "linux")]
    async fn widen(point: &str) -> Result<()> {
        let lines = Self::mount_table().await?;
        let device = lines.lines().rev().find_map(|line| {
            let mut fields = line.split_whitespace().skip(2);
            let device = fields.next()?;
            let directory = Self::mount_directory(fields.nth(1)?);
            let at = directory.strip_suffix(point)?;
            (at.is_empty() || at.ends_with('/')).then_some(device)
        });
        let Some(device) = device else {
            bail!(NotFound, "the drive at {point} without its mount line");
        };
        let Some(sysfs) = Self::backing_mount(&lines) else {
            bail!(NotFound, "no sysfs mount exposes the backing devices");
        };
        for (name, value) in BACKING {
            let path = PathBuf::try_from(format!("{sysfs}/{device}{name}"))?;
            let options = FileOptions::default().write_only();
            let file = builtins::fs::open_file(&path, options).await?;
            let (fd, count) = (file.as_raw_fd(), value.len().to_u64());
            let written = builtins::pipe::write(value, fd, count, false).await;
            file.close().await?;
            written?;
        }
        Ok(())
    }

    /// Finds the backing device class in this mount namespace. A full
    /// sysfs mount or a bind mount of the class can expose it.
    #[cfg(target_os = "linux")]
    fn backing_mount(table: &str) -> Option<String> {
        let mounts = table.lines().filter_map(|line| {
            let (mount, filesystem) = line.split_once(" - ")?;
            if filesystem.split_ascii_whitespace().next()? != "sysfs" {
                return None;
            }
            let mut fields = mount.split_ascii_whitespace().skip(3);
            let root = fields.next()?;
            let directory = Self::mount_directory(fields.next()?);
            let options = fields.next()?;
            let relative = match root {
                "/" => "class/bdi",
                "/class" => "bdi",
                "/class/bdi" => "",
                _ => return None,
            };
            let directory = directory.trim_end_matches('/');
            let path = if relative.is_empty() {
                directory.to_string()
            } else {
                format!("{directory}/{relative}")
            };
            let writable = options.split(',').any(|option| option == "rw");
            Some((writable, path))
        });
        let mut first = None;
        for (writable, path) in mounts {
            if writable {
                return Some(path);
            }
            first.get_or_insert(path);
        }
        first
    }

    #[cfg(target_os = "linux")]
    fn mount_directory(value: &str) -> String {
        value
            .replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\012", "\n")
            .replace("\\134", "\\")
    }

    /// Aborts the session of the drive at `point` and detaches it, so the
    /// read of its `serve` ends at once, also while a process holds a file or
    /// its working directory there.
    #[cfg(target_os = "linux")]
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
    #[cfg(target_os = "linux")]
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
    #[cfg(target_os = "linux")]
    pub async fn serve(self) -> Result<()> {
        self.hand(future::pending()).await.map(drop)
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다." and "NVMe-over-WebSocket 과 FS-over-WebSocket
    // 은 로컬에서의 벤치마킹 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게
    // 최대한 낼 수 있어야 하며, 여기서 성능이란 대역폭과 지연시간을
    // 의미한다."
    /// Answers each request of the kernel until the unmount ends the read of
    /// /dev/fuse, then closes the device and the link and answers `None`.
    /// Each `READ` and `WRITE` goes ahead on the link once it is read, the way
    /// an NVMe host keeps several submissions in flight, and the link answers
    /// its commands in their order, so each answer reaches the request at the
    /// head of the flight; a `WRITE` answers the kernel once its command
    /// leaves, and the first fault the answers of those commands name answers
    /// the next `FLUSH` or `FSYNC`; the read of /dev/fuse and the receive of
    /// the link stay in flight across turns, each reply leaves beside them and
    /// the receive of the next answer, and every other request waits until the
    /// answers in flight are written. Once `hand` completes, the drive asks
    /// the lookup of `HAND` under its mount point and answers every request
    /// up to that lookup, so no request stands read and unanswered and no
    /// work of the drive outlives the hand; then it closes the link and
    /// answers the open device beside the state of its mount point and
    /// nodes, for `adopt` in the owner that follows.
    #[cfg(target_os = "linux")]
    pub async fn hand(
        mut self,
        hand: impl Future<Output = ()>,
    ) -> Result<Option<(OwnedFd, Vec<u8>)>> {
        let fd = self.device.as_raw_fd();
        let pipe = builtins::pipe::pipe2::<u8>(PIPE).await?;
        let mut reply = Vec::new();
        let mut written = Ok(());
        let mut fault = 0;
        let mut flight = VecDeque::<(u64, u32, u32, u32)>::new();
        let mut hand = pin!(hand.fuse());
        let mut asked = pin!(None.map(Self::lookup));
        let mut reading = pin!(Some(Self::request(fd, Vec::new())));
        loop {
            let held = {
                let receive =
                    |(answer, next): (Vec<u8>, (u64, u32, u32, u32))| {
                        let (unique, opcode, bytes, parts) = next;
                        let read =
                            (opcode == READ).then_some((unique, bytes, parts));
                        Self::receive(&self.link, answer, read, (&pipe, fd))
                    };
                let mut receiving = pin!(None.map(receive));
                let send = |reply| Self::reply(fd, reply);
                let mut writing = pin!(None.map(send));
                let mut ready = None;
                let mut other = None;
                loop {
                    if flight.is_empty() && writing.is_none() && other.is_some()
                    {
                        break other;
                    }
                    // A `WRITE` takes no reply.
                    let more =
                        flight.front().is_some_and(|&(_, op, ..)| op == WRITE);
                    let event = future::poll_fn(|cx| {
                        if hand.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(Event::Hand);
                        }
                        if let Some(lookup) = asked.as_mut().as_pin_mut()
                            && lookup.poll(cx).is_ready()
                        {
                            return Poll::Ready(Event::Asked);
                        }
                        if let Some(write) = writing.as_mut().as_pin_mut()
                            && let Poll::Ready(wrote) = write.poll(cx)
                        {
                            return Poll::Ready(Event::Written(wrote));
                        }
                        // The answer that arrives while a reply leaves waits
                        // until that write ends.
                        if ready.is_none()
                            && let Some(receive) =
                                receiving.as_mut().as_pin_mut()
                            && let Poll::Ready(received) = receive.poll(cx)
                        {
                            receiving.set(None);
                            ready = Some(received);
                        }
                        if (writing.is_none() || more)
                            && let Some(received) = ready.take()
                        {
                            return Poll::Ready(Event::Received(received));
                        }
                        match reading.as_mut().as_pin_mut().map(|r| r.poll(cx))
                        {
                            Some(Poll::Ready(read)) => {
                                Poll::Ready(Event::Read(read))
                            }
                            _ => Poll::Pending,
                        }
                    })
                    .await;
                    match event {
                        Event::Hand => {
                            let lookup = format!("{}/{HAND}", self.point);
                            let lookup = PathBuf::try_from(lookup).ok();
                            asked.set(lookup.map(Self::lookup));
                        }
                        Event::Asked => asked.set(None),
                        Event::Received((mut answer, received)) => {
                            receiving.set(None);
                            let (unique, opcode, ..) =
                                flight.pop_front().unwrap_or_default();
                            let next = flight.front().copied();
                            // A `WRITE` answered the kernel once its command
                            // left; the first fault its answer names waits
                            // for the next `FLUSH` or `FSYNC`.
                            if opcode == WRITE {
                                let data = received.and_then(|_| {
                                    Self::data(&answer).map(drop)
                                });
                                if let Err(error) = data
                                    && fault == 0
                                {
                                    fault = Self::errno(&error);
                                }
                                match next {
                                    Some(next) => receiving
                                        .set(Some(receive((answer, next)))),
                                    None => self.answer = answer,
                                }
                                continue;
                            }
                            let error = match received {
                                // The reply of a `READ` left through the pipe.
                                Ok(true) => None,
                                // 교시: "NVMe-over-WebSocket 과
                                // FS-over-WebSocket 은 로컬에서의 벤치마킹 시
                                // 각각 H/W 성능과 드라이버 성능을 거의 동일하게
                                // 최대한 낼 수 있어야 하며"
                                // The short reply of a `READ` stands behind
                                // the room of its head in the answer, so the
                                // answer itself becomes the reply.
                                Ok(false) => {
                                    mem::swap(&mut reply, &mut answer);
                                    Some(0)
                                }
                                Err(error) => {
                                    reply.clear();
                                    reply.resize(OUT_HEADER, 0);
                                    Some(Self::errno(&error))
                                }
                            };
                            self.answer = answer;
                            // After the unmount each answer in flight stays
                            // unwritten: the kernel holds its request no more.
                            let ended = matches!(other, Some((_, Err(_))));
                            if let Some(next) = next {
                                let answer = mem::take(&mut self.answer);
                                receiving.set(Some(receive((answer, next))));
                            }
                            if let Some(error) = error
                                && !ended
                            {
                                Self::seal(&mut reply, error, unique);
                                let reply = mem::take(&mut reply);
                                writing.set(Some(send(reply)));
                            }
                        }
                        Event::Written((buffer, wrote)) => {
                            writing.set(None);
                            reply = buffer;
                            if let Err(error) = wrote {
                                written = Err(error);
                                break None;
                            }
                        }
                        Event::Read((mut request, read)) => {
                            reading.set(None);
                            // A read that ended holds no request to parse.
                            let fuse = request.get(ROOM..).unwrap_or_default();
                            let head = match read {
                                Ok(_) => Self::head(fuse).ok(),
                                Err(_) => None,
                            };
                            let ahead = [READ, WRITE];
                            let head = head
                                .filter(|head| ahead.contains(&head.opcode));
                            let Some(head) = head else {
                                other = Some((request, read));
                                continue;
                            };
                            let sent = match self.path(head.nodeid) {
                                Ok(path) => {
                                    let message = &mut self.message;
                                    let link = &self.link;
                                    let opcode = head.opcode;
                                    Self::ahead(
                                        link,
                                        message,
                                        opcode,
                                        &path,
                                        &mut request,
                                    )
                                    .await
                                }
                                Err(error) => Err(error),
                            };
                            match sent {
                                Ok((bytes, parts)) => {
                                    let unique = head.unique;
                                    flight.push_back((
                                        unique,
                                        head.opcode,
                                        bytes,
                                        parts,
                                    ));
                                    // The answer that waits in `ready` names
                                    // the receive of the next one.
                                    if receiving.is_none()
                                        && ready.is_none()
                                        && let Some(&next) = flight.front()
                                    {
                                        let answer =
                                            mem::take(&mut self.answer);
                                        let answer = (answer, next);
                                        receiving.set(Some(receive(answer)));
                                    }
                                    // 교시: "NVMe-over-WebSocket 과
                                    // FS-over-WebSocket 은 로컬에서의 벤치마킹
                                    // 시 각각 H/W 성능과 드라이버 성능을 거의
                                    // 동일하게 최대한 낼 수 있어야 하며"
                                    // A `WRITE` answers once its command
                                    // leaves, the way the far side answers it
                                    // once its work starts.
                                    if head.opcode == WRITE {
                                        reply.clear();
                                        reply.resize(OUT_HEADER, 0);
                                        Self::put32(&mut reply, &[bytes, 0]);
                                        Self::seal(&mut reply, 0, unique);
                                        let wrote =
                                            Self::write(fd, &reply).await;
                                        if let Err(error) = wrote {
                                            written = Err(error);
                                            break None;
                                        }
                                    }
                                }
                                Err(error) => {
                                    reply.clear();
                                    reply.resize(OUT_HEADER, 0);
                                    let error = Self::errno(&error);
                                    Self::seal(&mut reply, error, head.unique);
                                    let wrote = Self::write(fd, &reply).await;
                                    if let Err(error) = wrote {
                                        written = Err(error);
                                        break None;
                                    }
                                }
                            }
                            reading.set(Some(Self::request(fd, request)));
                        }
                    }
                }
            };
            let Some((request, Ok(_))) = held else {
                break;
            };
            let fuse = request.get(ROOM..).unwrap_or_default();
            let body = fuse.get(at::BODY..).unwrap_or_default();
            if let Ok(head) = Self::head(fuse) {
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
                    let error = match error {
                        0 if [FLUSH, FSYNC].contains(&head.opcode) => {
                            mem::take(&mut fault)
                        }
                        error => error,
                    };
                    Self::seal(&mut reply, error, head.unique);
                    if let Err(error) = Self::write(fd, &reply).await {
                        written = Err(error);
                        break;
                    }
                }
                if hand.is_terminated()
                    && head.opcode == LOOKUP
                    && head.nodeid == ROOT
                    && Self::name(body).is_ok_and(|name| name == HAND)
                {
                    // The answer, `NotFound` for a name that stands nowhere,
                    // names nothing the drive needs.
                    if let Some(lookup) = asked.as_mut().as_pin_mut() {
                        let _ = lookup.await;
                    }
                    let state = (self.next, &self.point, &self.nodes);
                    let state = state.to_json_bytes().await;
                    let closed = self.link.close().await;
                    return match closed.and(state) {
                        Ok(state) => Ok(Some((self.device, state))),
                        Err(error) => self.device.close().await.and(Err(error)),
                    };
                }
            }
            reading.set(Some(Self::request(fd, request)));
        }
        reading.set(None);
        let closed = self.device.close().await;
        written
            .and(closed)
            .and(self.link.close().await)
            .map(|()| None)
    }

    /// Reads the next request of /dev/fuse at `fd` into `request` and hands
    /// the buffer back beside the outcome: each read of /dev/fuse answers
    /// one request, so the read completes at its first progress (`nonblock`,
    /// core edma/io_uring/io.rs:156); a full read would wait for `BUFFER`
    /// bytes of later requests. The request lands `ROOM` bytes into the
    /// buffer, so a `WRITE` takes the head of its command in front of its
    /// data (`ahead`).
    #[cfg(target_os = "linux")]
    async fn request(
        fd: RawFd,
        mut request: Vec<u8>,
    ) -> (Vec<u8>, Result<u64>) {
        request.clear();
        request.resize(ROOM, 0);
        let read = builtins::pipe::read(fd, &mut request, BUFFER, true).await;
        (request, read)
    }

    /// Looks up `lookup`, the name `HAND` under the mount point, so the read
    /// in flight takes a request at once.
    #[cfg(target_os = "linux")]
    async fn lookup(lookup: PathBuf) -> Result<()> {
        builtins::fs::statx(&lookup).await.map(drop)
    }

    /// Receives the answer of the oldest command in flight on `link` into
    /// `answer` and hands the buffer back beside the outcome; the answers of
    /// a `READ` (`read`: its `unique`, its bytes and its parts) go through
    /// `splice` with the pipe and /dev/fuse of `to`, and the outcome names
    /// whether its reply left through the pipe.
    #[cfg(target_os = "linux")]
    async fn receive(
        link: &Link,
        mut answer: Vec<u8>,
        read: Option<(u64, u32, u32)>,
        to: (&TypedPipe2<u8>, RawFd),
    ) -> (Vec<u8>, Result<bool>) {
        answer.clear();
        let received = match read {
            Some(read) => Self::splice(link, &mut answer, read, to).await,
            None => link.receive(&mut answer).await.map(|()| false),
        };
        (answer, received)
    }

    // 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의 벤치마킹
    // 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게 최대한 낼 수 있어야
    // 하며"
    /// Receives the answers of the `parts` commands of the `READ` of `unique`
    /// for `size` bytes on `link` and writes its reply to /dev/fuse at `fd`
    /// through `pipe`: the head of the reply (`fuse_out_header`) for `size`
    /// bytes through one eDMA write into the pipe, the completion entry of
    /// each answer into `answer`, the data behind it spliced from the link
    /// into the pipe, and the whole reply spliced from the pipe into
    /// /dev/fuse in one eDMA splice, the one write of a reply the kernel
    /// takes (`fuse_dev_splice_write`), so the data reaches the kernel with
    /// one copy, and answers `true`. A shorter reply (the end of a file)
    /// leaves the pipe into `answer` behind the room of its head and answers
    /// `false`, the data of each answer behind a short one dropped; a failed
    /// command answers its status once the answers behind it arrive; the
    /// reply of a request the kernel interrupted and dropped answers ENOENT
    /// and leaves the pipe empty (fuse(4)).
    #[cfg(target_os = "linux")]
    async fn splice(
        link: &Link,
        answer: &mut Vec<u8>,
        (unique, size, parts): (u64, u32, u32),
        (pipe, fd): (&TypedPipe2<u8>, RawFd),
    ) -> Result<bool> {
        // A `READ` of at most `INPLACE` bytes answers in place: the answer
        // becomes the reply, its completion entry the room of the head.
        if size <= INPLACE {
            link.receive(answer).await?;
            return Self::data(answer).map(|_| false);
        }
        let (tx, rx) = (pipe.tx.as_raw_fd(), pipe.rx.as_raw_fd());
        let count = OUT_HEADER.saturating_add(size.to_usize());
        let len = Self::length(count);
        let mut head = [len.to_ne_bytes(), 0_i32.to_ne_bytes()].concat();
        head.extend_from_slice(&unique.to_ne_bytes());
        builtins::pipe::write(&head[..], tx, OUT_HEADER.to_u64(), false)
            .await?;
        let (mut piped, mut whole, mut status) =
            (OUT_HEADER.to_u64(), true, Ok(()));
        for _ in 0..parts {
            answer.clear();
            let rest = link.entry(answer, OUT_HEADER).await?;
            match Self::data(answer).map(drop) {
                Ok(()) if whole && status.is_ok() => {
                    link.pipe(rest.to_u64(), tx).await?;
                    piped = piped.saturating_add(rest.to_u64());
                    whole = rest == PART.to_usize();
                }
                Ok(()) => link.payload(answer, rest).await?,
                Err(error) => {
                    link.payload(answer, rest).await?;
                    status = status.and(Err(error));
                }
            }
        }
        if status.is_ok() && piped == count.to_u64() {
            return match builtins::pipe::splice(
                rx, STREAM, fd, STREAM, piped, true,
            )
            .await
            {
                Err(error) if *error.kind() != ErrorKind::NotFound => {
                    Err(error)
                }
                _ => Ok(true),
            };
        }
        answer.clear();
        builtins::pipe::read(rx, answer, piped, false).await?;
        status.map(|()| false)
    }

    // 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의
    // 벤치마킹 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게
    // 최대한 낼 수 있어야 하며"
    /// Sends the `READ` or the `WRITE` (`opcode`) of the request in
    /// `request` on `path` through `link` ahead of its answer, the head of
    /// each command encoded in `message`, and names the bytes a `WRITE`
    /// carries or a `READ` asks, beside the commands it sent: a `READ` goes
    /// as one command per `PART` bytes, and a `WRITE` as one command whose
    /// entry and path take the room in front of its data, so the data leaves
    /// from `request` itself through `Link::send_in`; a path longer than
    /// that room answers `InvalidInput`.
    #[cfg(target_os = "linux")]
    async fn ahead(
        link: &Link,
        message: &mut Vec<u8>,
        opcode: u32,
        path: &str,
        request: &mut [u8],
    ) -> Result<(u32, u32)> {
        let body = request.get(ROOM.saturating_add(at::BODY)..);
        let body = body.unwrap_or_default();
        let offset = Self::u64_at(body, at::OFFSET)?;
        let size = Self::u32_at(body, at::SIZE)?;
        if opcode == WRITE {
            let start = ROOM.saturating_add(at::BODY);
            let start = start.saturating_add(at::WRITE_DATA);
            let data = request.get(start..).unwrap_or_default();
            let bytes = data.len().min(size.to_usize());
            let end = start.saturating_add(bytes);
            message.clear();
            Command::new(Command::WRITE, CID, path, offset, 0, &[])?
                .encode(message);
            let head = start.saturating_sub(message.len());
            let room = request.get_mut(head..start).unwrap_or_default();
            if room.len() != message.len() {
                bail!(InvalidInput, "a path of {} bytes", path.len());
            }
            room.copy_from_slice(message);
            let request = request.get_mut(..end).unwrap_or_default();
            link.send_in(request, head).await?;
            return Ok((Self::length(bytes), 1));
        }
        let parts = size.div_ceil(PART).max(1);
        for part in 0..parts {
            let at = part.saturating_mul(PART);
            let length = size.saturating_sub(at).min(PART);
            let offset = offset.saturating_add(at.into());
            message.clear();
            Command::new(Command::READ, CID, path, offset, length, &[])?
                .encode(message);
            link.send(message).await?;
        }
        Ok((size, parts))
    }

    /// Writes `reply` to /dev/fuse at `fd` and hands the buffer back beside
    /// the outcome.
    #[cfg(target_os = "linux")]
    async fn reply(fd: RawFd, reply: Vec<u8>) -> (Vec<u8>, Result<()>) {
        let wrote = Self::write(fd, &reply).await;
        (reply, wrote)
    }

    /// Writes the head of `reply` (`fuse_out_header`): its length, the
    /// negative errno `error` and the `unique` of its request.
    fn seal(reply: &mut [u8], error: i32, unique: u64) {
        let len = Self::length(reply.len());
        reply[..OUT_HEADER / 2].copy_from_slice(
            &[len.to_ne_bytes(), error.to_ne_bytes()].concat(),
        );
        reply[OUT_HEADER / 2..OUT_HEADER]
            .copy_from_slice(&unique.to_ne_bytes());
    }

    /// Writes `reply` to /dev/fuse at `fd`: the answer of a request the
    /// kernel interrupted and dropped answers ENOENT (fuse(4)), and the drive
    /// serves on; any other failure ends it.
    #[cfg(target_os = "linux")]
    async fn write(fd: RawFd, reply: &[u8]) -> Result<()> {
        let count = reply.len().to_u64();
        match builtins::pipe::write(reply, fd, count, false).await {
            Err(error) if *error.kind() != ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }

    /// The data of the completion in `answer`; a failed command answers its
    /// status.
    fn data(answer: &[u8]) -> Result<&[u8]> {
        let completion = Completion::decode(answer)?;
        completion.status()?;
        Ok(completion.data())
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
            #[cfg(target_os = "linux")]
            INIT => {
                let flags = Self::u32_at(body, at::INIT_FLAGS)? & INIT_FLAGS;
                let start = reply.len();
                Self::put32(
                    reply,
                    &[MAJOR, MINOR, READAHEAD, flags, BACKGROUND],
                );
                Self::put32(reply, &[MAX_WRITE, 1, MAX_PAGES]);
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
                let data = self
                    .ask(opcode, &path, Self::owner(head), mode, &[])
                    .await?;
                if head.opcode == MKNOD {
                    self.entry(head, path, reply).await?;
                } else {
                    let (record, _) = Record::decode(data)?;
                    let stat = (record.metadata(), record.owner());
                    self.entry_of(head, path, stat, reply);
                }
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
                let path = self.path(ROOT)?;
                let space = Space::decode(
                    self.ask(Command::STATFS, &path, 0, 0, &[]).await?,
                )?;
                let start = reply.len();
                Self::put64(
                    reply,
                    &[
                        space.blocks,
                        space.free,
                        space.available,
                        space.files,
                        space.free_files,
                    ],
                );
                Self::put32(
                    reply,
                    &[space.block_size, NAME_LENGTH, space.block_size],
                );
                reply.resize(start + STATFS_OUT, 0);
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
        Self::data(&self.answer)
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
        self.entry_of(head, path, stat, reply);
        Ok(())
    }

    /// Appends the entry of `path` for the request of `head` from the record
    /// the command that made it answered, with zero further round trip.
    fn entry_of(
        &mut self,
        head: Request,
        path: String,
        stat: (FileMetadata, u64),
        reply: &mut Vec<u8>,
    ) {
        let nodeid = self.node(path);
        Self::put64(reply, &[nodeid, 0, VALID, VALID, 0]);
        Self::attr(reply, head, nodeid, stat);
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
        #[cfg(target_os = "macos")]
        Self::put64(reply, &[0]); // No birth time is reported by the link.
        let (user, group, mode) = match (owner.high_half(), owner.low_half()) {
            (u32::MAX, u32::MAX) => (head.uid, head.gid, mode | RIGHTS),
            (user, group) => (user, group, mode),
        };
        Self::put32(reply, &[nsecs, nsecs, nsecs]);
        #[cfg(target_os = "macos")]
        Self::put32(reply, &[0]);
        Self::put32(reply, &[mode, 1, user, group, 0]);
        #[cfg(target_os = "macos")]
        Self::put32(reply, &[0]);
        Self::put32(reply, &[BLOCK_SIZE, 0]);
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

#[cfg(all(test, target_os = "linux"))]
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
        let mut controller = Controller::default();
        {
            let (frames, sender) = socket.split();
            let mut frames = pin!(frames);
            let mut completion = Vec::new();
            let same = async |path: PathBuf| -> Result<PathBuf> { Ok(path) };
            while let Some(frame) = frames.next().await {
                completion.clear();
                let bytes = frame.bytes();
                controller.answer(&bytes, &mut completion, &same).await?;
                sender.send(WebSocketFrame::new(0x2, &completion)).await?;
            }
        }
        let closed = controller.close().await;
        closed.and(socket.close().await)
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
