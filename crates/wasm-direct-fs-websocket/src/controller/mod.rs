//! The controller side of the file command set over WebSocket: each command of
//! a mount answered through the eDMA file works of wasm-direct-core.

mod consts;

use alloc::{borrow::Cow, rc::Rc, string::String, vec::Vec};
use core::str;

use wasm_direct_core::{
    builtins,
    error::{Error, bail},
    fd::{AsRawFd, RawFd},
    fs::{DIR_MODE, DirEntry, File, FileMetadata, FileOptions, FileType},
    future::{LocalJoinHandle, spawn_local},
    futures::{
        TryStreamExt,
        future::{FusedFuture, join_all},
    },
    path::PathBuf,
    primitive::UnsignedPrimitive,
    result::Result,
    sys::device::nvme::squeue::NvmeCommandOpcode,
    time::Duration,
};

use crate::{
    command::Command, completion::Completion, record::Record, space::Space,
};

use self::consts::{
    AHEAD, DOTS, NAME, PARENTS, SHUT, SHUT_RECORD, VALUE, WIDTH, WRITEBACK,
};

/// The work of the writes ahead, which hands their file back with their
/// outcome.
type Write = LocalJoinHandle<(File, Result<()>)>;

// 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만 허용하고,
// 예외는 없다." and "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만
// 가능하고, 예외는 없다." and "NVMe-over-WebSocket 과 FS-over-WebSocket 은
// 로컬에서의 벤치마킹 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게 최대한
// 낼 수 있어야 하며, 여기서 성능이란 대역폭과 지연시간을 의미한다."
/// The controller side of a mount: it answers each command a mount driver
/// submits with its completion, the way an NVMe controller answers the
/// entries of its submission queue, each through the eDMA file works of
/// wasm-direct-core. A read appends the bytes of the file straight after the
/// entry of its completion, so its bytes take one read and zero copies here.
/// It holds no timer or poll: the side that serves the mount awaits each
/// message on its eDMA socket recv, so a mount at rest spends zero CPU.
/// The file of the last read or write stays open for the next command of its
/// kind and path, so a run of reads or writes walks and opens its file once,
/// and a run of writes starts the writeback of its file through one fsync
/// work of its own each time `WRITEBACK` bytes pass, so the disk writes the
/// run while its next writes arrive. A write answers as soon as its work
/// starts: its file and its bytes move into one eDMA work of their own, and
/// the next command, or the end of the mount, takes the file back once that
/// work ends, a fault of the write answering as the fault of that command,
/// so the answer of each write leaves while the disk takes its bytes. The
/// next write of that file on a range apart from the writes ahead joins them
/// with zero wait, up to `AHEAD` at once: its bytes move into one eDMA write
/// of their own on the descriptor of the file, and that work then takes the
/// file and the outcome of the writes before it, so the disk takes the next
/// write the moment the one before ends and the file closes after them all.
#[derive(Default)]
pub struct Controller {
    ahead: Option<(NvmeCommandOpcode, String, RawFd, Write)>,
    depth: usize,
    fault: Option<Error>,
    held: Option<(NvmeCommandOpcode, String, File)>,
    #[cfg(target_os = "linux")]
    proc_fd: core::cell::OnceCell<PathBuf>,
    share: Option<Rc<Vec<u8>>>,
    span: (u64, u64),
    splice: Option<Option<(RawFd, i64, u64)>>,
    writeback: Option<LocalJoinHandle<Result<()>>>,
    written: usize,
}

impl Controller {
    // 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의 벤치마킹
    // 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게 최대한 낼 수 있어야
    // 하며"
    /// Answers the command of `message` as `answer` does, apart from a read
    /// with bytes past its offset: its completion holds no data, and its
    /// answer names the descriptor of
    /// its file, the offset and the count of its bytes, at most the size the
    /// open measured past the offset, for the side that serves the mount to
    /// splice from the page cache of the file to its socket, as
    /// `File::copy_to_pipe` of wasm-direct-core does; the file stays open
    /// until the next command of another kind or path, or the end of the
    /// mount.
    pub async fn splice<R>(
        &mut self,
        message: &[u8],
        completion: &mut Vec<u8>,
        reach: &R,
    ) -> Result<Option<(RawFd, i64, u64)>>
    where
        R: AsyncFn(PathBuf) -> Result<PathBuf>,
    {
        self.splice = Some(None);
        let answered = self.answer(message, completion, reach).await;
        let splice = self.splice.take().flatten();
        answered.map(|()| splice)
    }

    /// Answers the command of `message`, appending its completion to
    /// `completion`: the completion of the command with its data, or the
    /// fault of the kind of the error of its work. Every path the work
    /// names, the path of the command, the target of a rename and each
    /// entry of a listing, goes through `reach` first, so the side that
    /// serves the mount places each path where its work runs, and a fault
    /// of `reach` answers as a fault of the work. A message out of form
    /// answers its error and appends nothing, so the side that serves the
    /// mount ends its connection.
    pub async fn answer<R>(
        &mut self,
        message: &[u8],
        completion: &mut Vec<u8>,
        reach: &R,
    ) -> Result<()>
    where
        R: AsyncFn(PathBuf) -> Result<PathBuf>,
    {
        let command = Command::decode(message)?;
        let start = completion.len();
        Completion::new(command.cid(), VALUE, &[]).encode(completion);
        if let Err(error) = self.work(&command, completion, reach).await {
            completion.truncate(start);
            Completion::fault(command.cid(), *error.kind()).encode(completion);
        }
        Ok(())
    }

    /// Answers the command of `message` as `answer` does, the bytes a write
    /// of it spawns staying a range of `message` itself, with zero copy.
    pub async fn answer_shared<R>(
        &mut self,
        message: &Rc<Vec<u8>>,
        completion: &mut Vec<u8>,
        reach: &R,
    ) -> Result<()>
    where
        R: AsyncFn(PathBuf) -> Result<PathBuf>,
    {
        self.share = Some(Rc::clone(message));
        let answered = self.answer(message, completion, reach).await;
        self.share = None;
        answered
    }

    /// Answers the command of `message` as `splice` does, the bytes a write
    /// of it spawns staying a range of `message` itself, with zero copy.
    pub async fn splice_shared<R>(
        &mut self,
        message: &Rc<Vec<u8>>,
        completion: &mut Vec<u8>,
        reach: &R,
    ) -> Result<Option<(RawFd, i64, u64)>>
    where
        R: AsyncFn(PathBuf) -> Result<PathBuf>,
    {
        self.share = Some(Rc::clone(message));
        let spliced = self.splice(message, completion, reach).await;
        self.share = None;
        spliced
    }

    /// Answers the bytes `data` of the command at hand as the message it
    /// stands in with their range, or as a copy of them with their whole
    /// range where no message is shared.
    fn share(&self, data: &[u8]) -> (Rc<Vec<u8>>, usize, usize) {
        match self.share.as_ref() {
            Some(message) => {
                let from = data.as_ptr() as usize - message.as_ptr() as usize;
                (Rc::clone(message), from, from + data.len())
            }
            None => (Rc::new(data.to_vec()), 0, data.len()),
        }
    }

    /// Closes the file of the last read or write, at the end of the mount
    /// that sent it.
    pub async fn close(mut self) -> Result<()> {
        self.land().await;
        let landed = self.fault.take().map_or(Ok(()), Err);
        let settled = landed.and(self.settle().await);
        match self.held {
            Some((.., file)) => settled.and(file.close().await),
            None => settled,
        }
    }

    /// Takes the file of the writes ahead back as the held file once their
    /// work ends, keeping their fault for the next command of `work`, so a
    /// command that reads or moves the file runs after the writes.
    pub async fn land(&mut self) {
        if let Some((kind, path, _, write)) = self.ahead.take() {
            let (file, written) = write.await;
            self.held = Some((kind, path, file));
            self.fault = written.err();
        }
    }

    /// Answers whether `command` writes the file of the writes ahead on a
    /// range apart from theirs while they number fewer than `AHEAD`, so its
    /// write joins them through `chain` with zero wait.
    fn beside(&self, command: &Command<'_>) -> bool {
        let ((start, end), (from, to)) = (Self::range(command), self.span);
        let same = self.ahead.as_ref().is_some_and(|(kind, path, ..)| {
            *kind == command.opcode() && path == command.path()
        });
        same && self.depth < AHEAD && (end <= from || to <= start)
    }

    /// Writes the bytes of `command` through one eDMA write of their own on
    /// the descriptor of the writes ahead `ahead`, beside them: that work
    /// then takes their file and their outcome, so the file closes only
    /// after every write ahead, a short write answering `UnexpectedEof`.
    async fn chain(
        &mut self,
        command: &Command<'_>,
        (opcode, path, fd, write): (NvmeCommandOpcode, String, RawFd, Write),
    ) -> Result<()> {
        let (offset, bytes) = (command.offset().to_signed(), command.data());
        let ((bytes, from, to), (start, end)) =
            (self.share(bytes), Self::range(command));
        let count = to - from;
        let joined = spawn_local(async move {
            let length = count.to_u64();
            let moved = async {
                let source = &bytes[from..to];
                let moved =
                    builtins::pipe::pwrite(source, fd, offset, length, false)
                        .await?;
                if moved != length {
                    bail!(UnexpectedEof, "{moved} of {length} bytes moved");
                }
                Ok(())
            };
            let moved = moved.await;
            let (file, before) = write.await;
            (file, before.and(moved))
        });
        self.depth += 1;
        self.span = (self.span.0.min(start), self.span.1.max(end));
        self.ahead = Some((opcode, path, fd, joined));
        self.write_back(fd, count).await
    }

    /// Answers the range of the bytes of `command`, from its offset to the
    /// end of its data.
    fn range(command: &Command<'_>) -> (u64, u64) {
        let start = command.offset();
        (start, start.saturating_add(command.data().len().to_u64()))
    }

    /// Awaits the writeback work the last run of writes started, so its
    /// fault answers as the fault of the command that ends the run and its
    /// file closes only after it.
    async fn settle(&mut self) -> Result<()> {
        self.written = 0;
        match self.writeback.take() {
            Some(writeback) => writeback.await,
            None => Ok(()),
        }
    }

    /// Runs the work of `command` on its path as `reach` answers it,
    /// appending its answer to `data`: a read or a write of the kind and the
    /// path of the last one goes through its held file, a `TIMES` of that
    /// path leaves it held, every other command closes that file first, a
    /// listing walks its own directory, and every
    /// other command runs on the entry beneath its parent through `beneath`.
    async fn work<R>(
        &mut self,
        command: &Command<'_>,
        data: &mut Vec<u8>,
        reach: &R,
    ) -> Result<()>
    where
        R: AsyncFn(PathBuf) -> Result<PathBuf>,
    {
        if !self.beside(command) {
            self.land().await;
        }
        if let Some(error) = self.fault.take() {
            return Err(error);
        }
        if let Some(ahead) = self.ahead.take() {
            return self.chain(command, ahead).await;
        }
        let opcode = command.opcode();
        let held = match self.held.take() {
            Some((kind, path, file))
                if kind == opcode && path == command.path() =>
            {
                Some(file)
            }
            // 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의
            // 벤치마킹 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게
            // 최대한 낼 수 있어야 하며"
            // A `TIMES` of the held file, the mtime a FUSE writeback sends in
            // the middle of a run of writes, lands after the writes ahead and
            // keeps that file held with its writeback running.
            Some(kept)
                if opcode == Command::TIMES && kept.1 == command.path() =>
            {
                self.held = Some(kept);
                None
            }
            Some((.., file)) => {
                self.settle().await.and(file.close().await)?;
                None
            }
            None => None,
        };
        if let Some(file) = held {
            return self.through(command, file, data).await;
        }
        let path = reach(PathBuf::try_from(command.path())?).await?;
        match opcode {
            Command::LIST => self.list(&path, data, reach).await,
            Command::READ | Command::WRITE => {
                let options = match opcode {
                    Command::READ => FileOptions::default().read_only(),
                    _ => FileOptions::default().write_only(),
                };
                let options = options.no_follow();
                let open =
                    async |path: PathBuf| File::open(&path, options).await;
                let file = self.beneath(&path, open).await?;
                self.through(command, file, data).await
            }
            _ => {
                let run = async |path: PathBuf| {
                    self.run(command, &path, data, reach).await
                };
                self.beneath(&path, run).await
            }
        }
    }

    /// Runs the work of `command` through the eDMA works of wasm-direct-core
    /// on `path`, and on its target as `reach` answers it, appending its
    /// answer to `data`.
    /// `LINK`, `NODE`, `RESIZE`, `SYMLINK` and `TIMES` give a second name, a
    /// special file, the size, a symbolic link and the modification time
    /// through the os item of their platform, since wasm-direct-core holds no
    /// work that does any of them, and `READLINK` reads the reparse point of
    /// a Windows link through the os items of Windows, since the `read_link`
    /// work of wasm-direct-core stands for unix. `CREATE`, `DIRECTORY`,
    /// `NODE` and `SYMLINK` give each entry they make the owner of the
    /// offset and the mode of the length through the os items of unix, past
    /// the umask of the process, and `MODE` and `OWNER` set the rights and
    /// the owner of an entry that stands through the same os items, since
    /// wasm-direct-core holds no work that sets either.
    async fn run<R>(
        &self,
        command: &Command<'_>,
        path: &PathBuf,
        data: &mut Vec<u8>,
        reach: &R,
    ) -> Result<()>
    where
        R: AsyncFn(PathBuf) -> Result<PathBuf>,
    {
        let offset = command.offset().to_signed();
        match command.opcode() {
            Command::CREATE => {
                Self::create(path, command.offset(), command.length()).await?;
                let metadata = Self::stat(path).await?;
                let owner = Self::owner(path)?;
                Record::new(metadata, owner, NAME)?.encode(data);
                Ok(())
            }
            Command::DIRECTORY => {
                builtins::fs::mkdir(path, DIR_MODE, PARENTS).await?;
                Self::own_directory(path, command.offset(), command.length())
                    .await?;
                let metadata = Self::stat(path).await?;
                let owner = Self::owner(path)?;
                Record::new(metadata, owner, NAME)?.encode(data);
                Ok(())
            }
            Command::FLUSH => {
                let options = FileOptions::default().write_only().no_follow();
                let file = File::open(path, options).await?;
                let flushed = file.flush().await;
                file.close().await?;
                flushed
            }
            Command::LINK => {
                let Ok(target) = str::from_utf8(command.data()) else {
                    bail!(InvalidData, "target path outside UTF-8");
                };
                let target = reach(PathBuf::try_from(target)?).await?;
                let link = async |target: PathBuf| Self::link(path, &target);
                self.beneath(&target, link).await
            }
            Command::MODE => {
                let asker = command.offset().high_half();
                self.set_mode(path, asker, command.length()).await
            }
            Command::NODE => {
                self.node(path, command.length(), command.offset()).await
            }
            Command::OWNER => {
                Self::set_owner(path, command.offset(), command.length()).await
            }
            Command::READLINK => {
                data.extend_from_slice(Self::target(path).await?.as_bytes());
                Ok(())
            }
            Command::REMOVE => {
                if Self::directory(path).await? {
                    builtins::fs::rmdir(path).await
                } else {
                    builtins::fs::unlink(path).await
                }
            }
            Command::RENAME => {
                let Ok(target) = str::from_utf8(command.data()) else {
                    bail!(InvalidData, "target path outside UTF-8");
                };
                let target = reach(PathBuf::try_from(target)?).await?;
                let rename = async |target: PathBuf| {
                    builtins::fs::rename(path, &target).await
                };
                self.beneath(&target, rename).await
            }
            Command::RESIZE => {
                let options = FileOptions::default().write_only().no_follow();
                let file = File::open(path, options).await?;
                let resized = Self::resize(&file, offset);
                file.close().await?;
                resized
            }
            Command::STAT => {
                let metadata = Self::stat(path).await?;
                let owner = Self::owner(path)?;
                Record::new(metadata, owner, NAME)?.encode(data);
                Ok(())
            }
            Command::STATFS => {
                self.space(path).await?.encode(data);
                Ok(())
            }
            Command::SYMLINK => {
                let Ok(target) = str::from_utf8(command.data()) else {
                    bail!(InvalidData, "target path outside UTF-8");
                };
                Self::symlink(&PathBuf::try_from(target)?, path).await?;
                Self::own_symlink(path, command.offset()).await
            }
            Command::TIMES => Self::time(path, offset, command.length()).await,
            opcode => bail!(InvalidData, "command {opcode:?} outside the set"),
        }
    }

    /// Reads the bytes of `command` at its offset through `file` into `data`,
    /// the file held after for the next command of the same kind and path,
    /// or writes them through one eDMA work of their own that takes `file`
    /// and a copy of the bytes, the file ahead until `land` takes it back.
    async fn through(
        &mut self,
        command: &Command<'_>,
        file: File,
        data: &mut Vec<u8>,
    ) -> Result<()> {
        let offset = command.offset().to_signed();
        let (opcode, path) = (command.opcode(), command.path().into());
        if opcode == Command::READ {
            let count = u64::from(command.length());
            let left = file.metadata.size.saturating_sub(command.offset());
            let spliced = count.min(left);
            let read = match self.splice.as_mut() {
                Some(splice) if spliced > 0 => {
                    *splice = Some((file.as_raw_fd(), offset, spliced));
                    Ok(())
                }
                _ => file.read_buf(data, offset, count).await.map(drop),
            };
            self.held = Some((opcode, path, file));
            return read;
        }
        let (fd, (bytes, from, to)) =
            (file.as_raw_fd(), self.share(command.data()));
        let count = to - from;
        let write = spawn_local(async move {
            let written = file.write_to(offset, &bytes[from..to]).await;
            (file, written.map(drop))
        });
        (self.depth, self.span) = (1, Self::range(command));
        self.ahead = Some((opcode, path, fd, write));
        self.write_back(fd, count).await
    }

    /// Counts the `count` bytes just written to the file of `fd`, and once
    /// the writes since the last writeback work reach `WRITEBACK` and that
    /// work has ended, answers its outcome and starts the next one: one eDMA
    /// fsync of that file spawned beside the commands that follow.
    async fn write_back(&mut self, fd: RawFd, count: usize) -> Result<()> {
        self.written += count;
        let running = self.writeback.as_ref();
        if self.written < WRITEBACK
            || running.is_some_and(|w| !w.is_terminated())
        {
            return Ok(());
        }
        let settled = self.settle().await;
        self.writeback = Some(spawn_local(builtins::fs::fsync(fd)));
        settled
    }

    /// Appends one record to `data` for each entry of the directory `path`
    /// without its own two dots, each with the metadata of its own entry as
    /// `reach` places it, the link itself for a link. Linux and macOS list
    /// the directory itself beneath its parent through `beneath`, so a
    /// symbolic link a user swaps in for the directory or a parent of it
    /// answers `ELOOP`, and an entry `reach` leaves where it stands reads
    /// beneath the same descriptor. An entry whose metadata work answers a
    /// fault of `SHUT`, one the controller opens none of, answers the kind
    /// its listing names with zero rights, so the listing of the root of a
    /// Windows volume answers `System Volume Information` and `pagefile.sys`
    /// beside every other entry.
    async fn list<R>(
        &self,
        path: &PathBuf,
        data: &mut Vec<u8>,
        reach: &R,
    ) -> Result<()>
    where
        R: AsyncFn(PathBuf) -> Result<PathBuf>,
    {
        let listed = cfg_select! {
            unix => path.join(consts::ITSELF),
            _ => path.clone(),
        };
        let list = async |held: PathBuf| {
            let entries = builtins::fs_stream::listdir(&held).await?;
            let entries: Vec<DirEntry> = entries.try_collect().await?;
            for chunk in entries.chunks(WIDTH) {
                let records = chunk
                    .iter()
                    .map(|entry| Self::entry(path, &held, entry, reach));
                for record in join_all(records).await {
                    if let Some((metadata, owner, name)) = record? {
                        Record::new(metadata, owner, &name)?.encode(data);
                    }
                }
            }
            Ok(())
        };
        self.beneath(&listed, list).await
    }

    /// The metadata, the owner and the name of `entry` of the listing of
    /// `path` held at `held`, its path placed through `reach` first: `None`
    /// for `.` and `..`, and the record of its kind alone for an entry a
    /// shut controller opens none of.
    async fn entry<'a, R>(
        path: &PathBuf,
        held: &PathBuf,
        entry: &'a DirEntry,
        reach: &R,
    ) -> Result<Option<(FileMetadata, u64, Cow<'a, str>)>>
    where
        R: AsyncFn(PathBuf) -> Result<PathBuf>,
    {
        let name = entry.name().unwrap_or_default().to_string_lossy();
        if DOTS.contains(&&*name) {
            return Ok(None);
        }
        let named = path.join(&name);
        let placed = reach(named.clone()).await?;
        let placed = if placed == named {
            held.join(&name)
        } else {
            placed
        };
        let metadata = if entry.is_symlink() {
            Self::stat(&placed).await
        } else {
            builtins::fs::statx(&placed).await
        };
        let metadata = match metadata {
            Err(error) if SHUT.contains(error.kind()) => Self::kind(entry.ty()),
            metadata => metadata?,
        };
        let owner = Self::owner(&placed)?;
        Ok(Some((metadata, owner, name)))
    }

    /// The record of an entry of the kind `ty` that the controller opens none
    /// of: `SHUT_RECORD` with the kind bits of stat(2) of `ty`, the reverse of
    /// `FileMetadata::ty` of wasm-direct-core.
    const fn kind(ty: FileType) -> FileMetadata {
        let mode = match ty {
            FileType::BlockDevice => consts::KIND_BLOCK,
            FileType::CharDevice => consts::KIND_CHARACTER,
            FileType::Directory => consts::KIND_DIRECTORY,
            FileType::File => consts::KIND_FILE,
            FileType::Pipe => consts::KIND_PIPE,
            FileType::Socket => consts::KIND_SOCKET,
            FileType::Symlink => consts::KIND_LINK,
            FileType::Unsupported => SHUT_RECORD.mode,
        };
        FileMetadata {
            mode,
            ..SHUT_RECORD
        }
    }

    /// Makes the special file `path` of `mode` and gives it the owner of
    /// `owner`, each through the descriptor the controller holds so no path a
    /// user can swap for a symbolic or a hard link carries the owner or the
    /// mode: a socket through the `bind_unix` work of wasm-direct-core, closed
    /// at once so its file stays and owned through a `O_PATH` descriptor of
    /// its own inode, and a FIFO through the os item of its platform, owned
    /// through a `O_NOFOLLOW` open of the FIFO itself. macOS opens no
    /// descriptor of a socket file (open(2) answers `EOPNOTSUPP` for one), and
    /// an owner or rights call through its path lands on whatever entry a
    /// user swaps in, a hard link to a file of root among them, so a socket of
    /// macOS keeps the owner and the rights its bind gives it.
    async fn node(&self, path: &PathBuf, mode: u32, owner: u64) -> Result<()> {
        let kind = FileMetadata {
            mode,
            mtime: Duration::UNIX_EPOCH,
            size: 0,
        };
        if kind.is_socket() {
            builtins::socket::bind_unix(path).await?.close().await?;
            return cfg_select! {
                target_os = "macos" => Ok(()),
                _ => self.own_socket(path, owner, mode).await,
            };
        }
        Self::fifo(path, mode)?;
        Self::own_fifo(path, owner, mode).await
    }
}

// 교시: "당연히 브라우저에서 '마운트'를 누르고 읽기/쓰기가 잘 작동되는지
// 검증해야 하며" and "반드시 사용해야만 하는 OS-의존성 외부 함수들, extern
// import 등은 모두 그 "반드시" 사용해야 하는 근거를, 특히 wasm-direct-core
// 로는 절대 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을 명확히 입증한
// 다음 src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야 한다."
cfg_select! {
    unix => {
        cfg_select! {
            target_os = "linux" => {
                use crate::os::linux::{
                    Stat, fchmod, fchmodat, fchown, fchownat, ftruncate, link,
                    mknod, open, openat, statx, symlink, utimensat,
                };
            }
            target_os = "macos" => {
                use crate::os::macos::{
                    Stat, fchmod, fchown, fstat, fstatat, ftruncate, link,
                    mknod, open, symlink, utimensat,
                };
            }
        }

        use core::mem::{MaybeUninit, discriminant};

        use wasm_direct_core::{
            error::ErrorKind,
            fd::{FromRawFd, OwnedFd},
            primitive::{SplitPrimitive, U64Primitive},
        };

        use self::consts::{
            DEVICE, FIFO_OPEN, HERE, LINK_OPEN, NOFOLLOW, OMIT, SUPERUSER,
            SYMBOLIC,
        };

        impl Controller {
            async fn space(&self, path: &PathBuf) -> Result<Space> {
                let fd = Self::open_entry(path, consts::WALK_OPEN).await?;
                let space = cfg_select! {
                    target_os = "linux" => crate::os::linux::space(fd.as_raw_fd()),
                    target_os = "macos" => crate::os::macos::space(fd.as_raw_fd()),
                };
                fd.close().await?;
                space
            }

            /// Makes the file `path` through the exclusive create of the
            /// `open` work of wasm-direct-core (`O_CREAT | O_EXCL`), so an
            /// entry a user put at the path, a symbolic or a hard link,
            /// answers `EEXIST` in place of being opened, and gives the very
            /// file it made the owner of `owner` and the rights of `mode`
            /// through its descriptor.
            async fn create(
                path: &PathBuf,
                owner: u64,
                mode: u32,
            ) -> Result<()> {
                let options =
                    FileOptions::default().create().exclusive().write_only();
                let file = File::open(path, options).await?;
                let fd = file.as_raw_fd();
                let owned = Self::own(fd, FileType::File, owner, mode);
                file.close().await?;
                owned
            }

            /// Whether `path` itself names a directory, by the whole
            /// `S_IFMT` kind of its own record: the mode of a socket and of a
            /// block device holds the bit of a directory too, and a link
            /// reads as a link.
            async fn directory(path: &PathBuf) -> Result<bool> {
                Ok(matches!(Self::stat(path).await?.ty(), FileType::Directory))
            }

            /// Gives the file at `path` the second name `target` through
            /// link(2); a failure answers the error of the kernel.
            fn link(path: &PathBuf, target: &PathBuf) -> Result<()> {
                // SAFETY: both paths name C strings that live past the call.
                if unsafe { link(path.as_ptr(), target.as_ptr()) } != 0 {
                    return Err(Error::last_os_error());
                }
                Ok(())
            }

            /// Makes the FIFO `path` of `mode` through mknod(2); a failure
            /// answers the error of the kernel.
            fn fifo(path: &PathBuf, mode: u32) -> Result<()> {
                // The kind and the rights of a mode stand in its low 16 bits,
                // the whole `mode_t` of macOS.
                let bits = cfg_select! {
                    target_os = "macos" => mode.low_half(),
                    _ => mode,
                };
                // SAFETY: `path` names a C string that lives past the call.
                if unsafe { mknod(path.as_ptr(), bits, DEVICE) } != 0 {
                    return Err(Error::last_os_error());
                }
                Ok(())
            }

            /// Answers whether the descriptor `fd` names the very entry of
            /// the kind `kind` the command made, before it takes any owner or
            /// rights: its record answers that kind and, beside a directory,
            /// which no user can link and whose count holds its own
            /// subdirectories, one link. `O_NOFOLLOW` stops a symbolic link a
            /// user swaps in and never a hard link, so a hard link to a file
            /// of another user, or any other kind put in place of the entry,
            /// answers `AlreadyExists`, as the exclusive create answers a
            /// taken name, and that file stays as it is; a failure of the
            /// record answers the error of the kernel.
            fn made(fd: RawFd, kind: FileType) -> Result<()> {
                let stat = Self::record(fd)?;
                let record = FileMetadata {
                    mode: stat.mode.into(),
                    mtime: Duration::UNIX_EPOCH,
                    size: 0,
                };
                let single =
                    matches!(kind, FileType::Directory) || stat.nlink == 1;
                if discriminant(&record.ty()) != discriminant(&kind) || !single
                {
                    bail!(AlreadyExists, "another entry stands at the path");
                }
                Ok(())
            }

            /// The record of the entry of the descriptor `fd`, its kind, its
            /// link count and its owner, through statx(2) under
            /// `AT_EMPTY_PATH` on Linux and fstat(2) on macOS; a failure
            /// answers the error of the kernel.
            fn record(fd: RawFd) -> Result<Stat> {
                let mut stat = MaybeUninit::<Stat>::uninit();
                // SAFETY: `fd` is an open descriptor held past the call, and
                // `stat` holds the whole record the call writes.
                let stated = cfg_select! {
                    target_os = "macos" => unsafe {
                        fstat(fd, stat.as_mut_ptr())
                    },
                    _ => unsafe {
                        statx(
                            fd,
                            c"".as_ptr(),
                            consts::EMPTY_PATH,
                            consts::STAT_MASK | consts::OWNER_MASK,
                            stat.as_mut_ptr(),
                        )
                    },
                };
                if stated != 0 {
                    return Err(Error::last_os_error());
                }
                // SAFETY: the call answered zero, so the record stands whole.
                Ok(unsafe { stat.assume_init() })
            }

            // 교시: "컨트롤러는 모든 권한을 무제한으로 여므로, 권한 제어나
            // 접근 제한 기능이 존재하면 안 된다." and "사용자는 컨트롤러를
            // 설치하는 것으로, 해당 PC 의 모든 권한을 제공하는 것에 동의한
            // 것이다."
            /// Answers whether the entry of the descriptor `fd` stands as the
            /// one the kernel admitted the request of the user `asker` for:
            /// chmod(2) and chown(2) admit the owner of an entry and the
            /// superuser, and the drive names the owner the volume holds, so
            /// an entry of another user answers `PermissionDenied`, the
            /// `EPERM` of chmod(2), only once a user swapped the path for a
            /// link to it after the kernel admitted the request, and that
            /// entry stays as it is.
            fn admitted(fd: RawFd, asker: u32) -> Result<()> {
                let stat = Self::record(fd)?;
                if asker != SUPERUSER && stat.uid != asker {
                    bail!(
                        PermissionDenied,
                        "an entry of the user {}",
                        stat.uid
                    );
                }
                Ok(())
            }

            /// Sets the rights of the entry `path` itself to `mode` for the
            /// user `asker` through the descriptor of an open of the entry
            /// under `O_PATH | O_NOFOLLOW` (`O_SYMLINK | O_NONBLOCK` on
            /// macOS), which names the very entry `admitted` reads; the
            /// path `answer` hands stands under the parent `beneath` holds,
            /// so a symbolic link a user swaps in anywhere on the path
            /// answers an error; a failure answers the error of the kernel.
            async fn set_mode(
                &self,
                path: &PathBuf,
                asker: u32,
                mode: u32,
            ) -> Result<()> {
                let entry = Self::open_entry(path, LINK_OPEN).await?;
                let fd = entry.as_raw_fd();
                let set = async {
                    Self::admitted(fd, asker)?;
                    self.chmod_held(fd, mode).await
                }
                .await;
                entry.close().await?;
                set
            }

            /// Gives the entry `path` itself the user of the high half and
            /// the group of the low half of `owner`, a half of `u32::MAX`
            /// leaving its own as it stands, for the user `asker` through the
            /// descriptor `set_mode` opens; a failure answers the error of
            /// the kernel.
            async fn set_owner(
                path: &PathBuf,
                owner: u64,
                asker: u32,
            ) -> Result<()> {
                let entry = Self::open_entry(path, LINK_OPEN).await?;
                let fd = entry.as_raw_fd();
                let set = Self::admitted(fd, asker)
                    .and_then(|()| Self::chown_held(fd, owner));
                entry.close().await?;
                set
            }

            /// Gives the entry of the descriptor `fd` the user of the high
            /// half and the group of the low half of `owner`, a half of
            /// `u32::MAX` leaving its own as it stands: fchownat(2) with the
            /// empty path under `AT_EMPTY_PATH` on Linux, which reaches the
            /// entry of an `O_PATH` descriptor, fchown(2) on macOS; a failure
            /// answers the error of the kernel.
            fn chown_held(fd: RawFd, owner: u64) -> Result<()> {
                let (user, group) = (owner.high_half(), owner.low_half());
                // SAFETY: `fd` is an open descriptor held past the call, and
                // the empty path names the entry of that descriptor.
                let owned = cfg_select! {
                    target_os = "macos" => unsafe { fchown(fd, user, group) },
                    _ => unsafe {
                        fchownat(
                            fd,
                            c"".as_ptr(),
                            user,
                            group,
                            consts::EMPTY_PATH,
                        )
                    },
                };
                if owned != 0 {
                    return Err(Error::last_os_error());
                }
                Ok(())
            }

            /// The owner the volume holds for the entry `path` itself, the
            /// user in the high half and the group in the low half, through
            /// the record of statx(2) on Linux and of fstatat(2) on macOS, a
            /// symbolic link answering its own; a failure answers the error of
            /// the kernel.
            fn owner(path: &PathBuf) -> Result<u64> {
                let mut stat = MaybeUninit::<Stat>::uninit();
                // SAFETY: `path` names a C string that lives past the call,
                // and `stat` holds the whole record the call writes.
                let stated = cfg_select! {
                    target_os = "macos" => unsafe {
                        fstatat(
                            HERE,
                            path.as_ptr(),
                            stat.as_mut_ptr(),
                            NOFOLLOW,
                        )
                    },
                    _ => unsafe {
                        statx(
                            HERE,
                            path.as_ptr(),
                            NOFOLLOW,
                            consts::OWNER_MASK,
                            stat.as_mut_ptr(),
                        )
                    },
                };
                if stated != 0 {
                    return Err(Error::last_os_error());
                }
                // SAFETY: the call answered zero, so the record stands whole.
                let stat = unsafe { stat.assume_init() };
                Ok(u64::from_halves(stat.uid, stat.gid))
            }

            /// Gives the entry of the descriptor `fd` the user of the high
            /// half and the group of the low half of `owner` through
            /// fchown(2), a half of `u32::MAX` leaving its own as it stands,
            /// and the rights of `mode` through fchmod(2), once `made` finds
            /// the descriptor names the entry of the kind `kind` the command
            /// made; each lands on that very entry, so no path a user can
            /// swap for a symbolic or a hard link carries the owner or the
            /// rights; a symbolic link takes its owner alone through
            /// `own_symlink`; a failure answers the error of the kernel.
            fn own(
                fd: RawFd,
                kind: FileType,
                owner: u64,
                mode: u32,
            ) -> Result<()> {
                Self::made(fd, kind)?;
                let (user, group) = (owner.high_half(), owner.low_half());
                // SAFETY: `fd` is an open descriptor held past the call.
                if unsafe { fchown(fd, user, group) } != 0 {
                    return Err(Error::last_os_error());
                }
                let bits = cfg_select! {
                    target_os = "macos" => mode.low_half(),
                    _ => mode,
                };
                // SAFETY: `fd` is an open descriptor held past the call.
                if unsafe { fchmod(fd, bits) } != 0 {
                    return Err(Error::last_os_error());
                }
                Ok(())
            }

            /// Opens the entry `path` itself with `flags`, which name
            /// `O_NOFOLLOW` or `O_SYMLINK` so a symbolic link a user swaps in
            /// answers an error in place of its target, beside `O_NONBLOCK`
            /// or `O_PATH`, which the `open` work of wasm-direct-core names
            /// none of; the descriptor closes through the eDMA close of
            /// wasm-direct-core; a failure answers the error of the kernel.
            async fn open_entry(path: &PathBuf, flags: i32) -> Result<OwnedFd> {
                // SAFETY: `path` names a C string that lives past the call.
                let fd = unsafe { open(path.as_ptr(), flags) };
                if fd < 0 {
                    return Err(Error::last_os_error());
                }
                // SAFETY: `open` answered a fresh descriptor this owns.
                unsafe { OwnedFd::from_raw_fd(fd) }
            }

            /// Gives the directory `path` the owner of `owner` and the rights
            /// of `mode` through the descriptor of the `open` work of
            /// wasm-direct-core on the directory itself under `O_NOFOLLOW`.
            async fn own_directory(
                path: &PathBuf,
                owner: u64,
                mode: u32,
            ) -> Result<()> {
                let options =
                    FileOptions::default().read_only().directory().no_follow();
                let entry = File::open(path, options).await?;
                let fd = entry.as_raw_fd();
                let owned = Self::own(fd, FileType::Directory, owner, mode);
                entry.close().await?;
                owned
            }

            /// Gives the FIFO `path` the owner of `owner` and the rights of
            /// `mode` through the descriptor of a `O_NOFOLLOW` open of the
            /// FIFO itself, which `O_NONBLOCK` answers without a writer.
            async fn own_fifo(
                path: &PathBuf,
                owner: u64,
                mode: u32,
            ) -> Result<()> {
                let entry = Self::open_entry(path, FIFO_OPEN).await?;
                let fd = entry.as_raw_fd();
                let owned = Self::own(fd, FileType::Pipe, owner, mode);
                entry.close().await?;
                owned
            }

            /// Gives the symbolic link `path` itself the owner of `owner`
            /// through the descriptor of an open of the link, so the owner
            /// lands on the link and never on its target: Linux opens it
            /// `O_PATH | O_NOFOLLOW` and answers fchownat(2) with the empty
            /// path under `AT_EMPTY_PATH`, macOS opens it `O_SYMLINK` and
            /// answers fchown(2), once `made` finds a link of one name there;
            /// a failure answers the error of the kernel.
            async fn own_symlink(path: &PathBuf, owner: u64) -> Result<()> {
                let entry = Self::open_entry(path, LINK_OPEN).await?;
                let owned = Self::own_link(entry.as_raw_fd(), owner);
                entry.close().await?;
                owned
            }

            /// Gives the symbolic link of the descriptor `fd` the owner of
            /// `owner` once `made` finds a link of one name there.
            fn own_link(fd: RawFd, owner: u64) -> Result<()> {
                Self::made(fd, FileType::Symlink)?;
                Self::chown_held(fd, owner)
            }

            /// Sets the size of `file` to `size` bytes through ftruncate(2):
            /// the bytes past it leave and a larger size reads as zeros; a
            /// failure answers the error of the kernel.
            fn resize(file: &File, size: i64) -> Result<()> {
                // SAFETY: `file` holds its descriptor open past the call.
                let resized = unsafe { ftruncate(file.as_raw_fd(), size) };
                if resized != 0 {
                    return Err(Error::last_os_error());
                }
                Ok(())
            }

            /// The metadata of `path` itself: a symbolic link answers its own
            /// record, the kind of a link with every right and the bytes of
            /// its target as its size, through the `read_link` work of
            /// wasm-direct-core, and every other entry answers the `statx`
            /// work, which reads through a link.
            async fn stat(path: &PathBuf) -> Result<FileMetadata> {
                match builtins::fs::read_link(path).await {
                    Ok(target) => Ok(FileMetadata {
                        mode: SYMBOLIC,
                        mtime: Duration::UNIX_EPOCH,
                        size: target.len().to_u64(),
                    }),
                    Err(error) if *error.kind() == ErrorKind::InvalidInput => {
                        builtins::fs::statx(path).await
                    }
                    Err(error) => Err(error),
                }
            }

            /// Makes the symbolic link `path` to `target` through
            /// symlink(2); the target stays the text its maker wrote, so it
            /// takes no reach; a failure answers the error of the kernel.
            async fn symlink(target: &PathBuf, path: &PathBuf) -> Result<()> {
                // SAFETY: both paths name C strings that live past the call.
                if unsafe { symlink(target.as_ptr(), path.as_ptr()) } != 0 {
                    return Err(Error::last_os_error());
                }
                Ok(())
            }

            /// The target of the symbolic link `path` through the
            /// `read_link` work of wasm-direct-core.
            async fn target(path: &PathBuf) -> Result<PathBuf> {
                builtins::fs::read_link(path).await
            }

            /// Sets the modification time of `path` to `secs` seconds and
            /// `nsecs` nanoseconds through utimensat(2), its access time as it
            /// stands; a directory takes its time the same way, and a
            /// symbolic link takes it on itself, its target untouched; a
            /// failure answers the error of the kernel.
            async fn time(path: &PathBuf, secs: i64, nsecs: u32) -> Result<()> {
                let times = [[0, OMIT], [secs, i64::from(nsecs)]];
                // SAFETY: `path` names a C string that lives past the call,
                // and `times` is the pair of `timespec` utimensat(2) reads.
                let timed = unsafe {
                    utimensat(HERE, path.as_ptr(), &raw const times, NOFOLLOW)
                };
                if timed != 0 {
                    return Err(Error::last_os_error());
                }
                Ok(())
            }
        }

        cfg_select! {
            target_os = "linux" => {
                use wasm_direct_core::futures::future::join;
                use wasm_direct_host::mounts::Mounts;

                use self::consts::PROC_FD;

                impl Controller {
                    async fn proc_fd(&self) -> Result<&PathBuf> {
                        if let Some(path) = self.proc_fd.get() {
                            return Ok(path);
                        }
                        let directory =
                            Mounts::read().await?.procfs()?.join(PROC_FD);
                        Ok(self.proc_fd.get_or_init(|| directory))
                    }

                    /// The descriptor of the parent directory of `path`, opened
                    /// link-free from the start of the path down, and the name
                    /// of its last component: a walk opens the start (the root
                    /// of an absolute path, the working directory of a relative
                    /// one, each the controller's own past the volume a user
                    /// writes under) `O_PATH | O_DIRECTORY | O_NOFOLLOW |
                    /// O_CLOEXEC` and each component from the descriptor of the
                    /// one before it, so a symbolic link a user swaps in for a
                    /// parent directory after the drive looks the path up
                    /// answers `ELOOP` and no make or remove reaches beyond the
                    /// drive, beside the descriptors of the directories the
                    /// walk passed, which `beneath` closes beside the work. A
                    /// failure answers the error of the kernel.
                    async fn parent(
                        path: &PathBuf,
                    ) -> Result<(OwnedFd, PathBuf, Vec<OwnedFd>)>
                    {
                        let bytes = path.as_bytes();
                        let cut =
                            bytes.iter().rposition(|&b| b == consts::SEPARATOR);
                        let (name, prefix) = match cut {
                            Some(cut) => (&bytes[cut + 1..], &bytes[..cut]),
                            None => (bytes, &bytes[..0]),
                        };
                        let Ok(name) = str::from_utf8(name) else {
                            bail!(InvalidData, "command path outside UTF-8");
                        };
                        let name = PathBuf::try_from(name)?;
                        let start = match bytes.first() {
                            Some(&consts::SEPARATOR) => c"/",
                            _ => c".",
                        };
                        // SAFETY: `start` names a C string that lives past the
                        // call.
                        let base =
                            unsafe { open(start.as_ptr(), consts::WALK_OPEN) };
                        if base < 0 {
                            return Err(Error::last_os_error());
                        }
                        // SAFETY: `open` answered a fresh descriptor this owns.
                        let mut dir = unsafe { OwnedFd::from_raw_fd(base) }?;
                        let mut walked = Vec::new();
                        for part in prefix.split(|&b| b == consts::SEPARATOR) {
                            if part.is_empty() {
                                continue;
                            }
                            let Ok(part) = str::from_utf8(part) else {
                                walked.push(dir);
                                Self::close_all(walked).await?;
                                bail!(InvalidData, "path outside UTF-8");
                            };
                            let part = PathBuf::try_from(part)?;
                            // SAFETY: `dir` holds its descriptor open past the
                            // call and `part` names a C string that lives past
                            // it.
                            let next = unsafe {
                                openat(
                                    dir.as_raw_fd(),
                                    part.as_ptr(),
                                    consts::WALK_OPEN,
                                )
                            };
                            walked.push(dir);
                            if next < 0 {
                                let error = Error::last_os_error();
                                Self::close_all(walked).await?;
                                return Err(error);
                            }
                            // SAFETY: `openat` answered a fresh descriptor this
                            // owns.
                            dir = unsafe { OwnedFd::from_raw_fd(next) }?;
                        }
                        Ok((dir, name, walked))
                    }

                    /// Closes every descriptor of `walked` through one round
                    /// of their eDMA closes, the first error of a close
                    /// answered once every close ends.
                    async fn close_all(walked: Vec<OwnedFd>) -> Result<()> {
                        join_all(walked.into_iter().map(OwnedFd::close))
                            .await
                            .into_iter()
                            .collect()
                    }

                    /// Runs `work` on the entry `path` beneath the descriptor
                    /// of its parent, which `parent` opens link-free: `work`
                    /// takes the path of the entry under the `/proc/self/fd`
                    /// entry of that descriptor, so every eDMA work of
                    /// wasm-direct-core and every os item on it resolves the
                    /// parent through the held descriptor, and a symbolic link
                    /// a user swaps in for a parent directory after the drive
                    /// looks the path up carries no command beyond the drive;
                    /// the descriptors of the directories the walk passed close
                    /// beside `work` in its own rounds, and the descriptor of
                    /// the parent once `work` ends.
                    async fn beneath<T, W>(
                        &self,
                        path: &PathBuf,
                        work: W,
                    ) -> Result<T>
                    where
                        W: AsyncFnOnce(PathBuf) -> Result<T>,
                    {
                        let proc_fd = self.proc_fd().await?;
                        let (dir, name, walked) = Self::parent(path).await?;
                        let fd = dir.as_raw_fd();
                        let name: &str = &name;
                        let held = proc_fd.join(&alloc::format!("{fd}/{name}"));
                        let worked = work(held);
                        let (worked, closed) =
                            join(worked, Self::close_all(walked)).await;
                        dir.close().await?;
                        closed?;
                        worked
                    }

                    /// Gives the socket `path`, which a bind leaves after it
                    /// closes, the owner of `owner` and the rights of `mode`
                    /// on its own inode, since fchmod(2) of a bound descriptor
                    /// reaches the socket object and never its file: a
                    /// `O_PATH` open pins the inode.
                    async fn own_socket(
                        &self,
                        path: &PathBuf,
                        owner: u64,
                        mode: u32,
                    ) -> Result<()> {
                        let entry = Self::open_entry(path, LINK_OPEN).await?;
                        let owned = self
                            .own_pinned(entry.as_raw_fd(), owner, mode)
                            .await;
                        entry.close().await?;
                        owned
                    }

                    /// Gives the socket of the `O_PATH` descriptor `fd` the
                    /// owner of `owner` through the empty path under
                    /// `AT_EMPTY_PATH` and the rights of `mode` through its
                    /// `/proc` entry, once `made` finds a socket of one name
                    /// there; a failure answers the error of the kernel.
                    async fn own_pinned(
                        &self,
                        fd: RawFd,
                        owner: u64,
                        mode: u32,
                    ) -> Result<()> {
                        Self::made(fd, FileType::Socket)?;
                        Self::chown_held(fd, owner)?;
                        self.chmod_held(fd, mode).await
                    }

                    /// Gives the entry of the `O_PATH` descriptor `fd` the
                    /// rights of `mode` through its `/proc` entry, since
                    /// fchmod(2) of an `O_PATH` descriptor answers `EBADF`; a
                    /// failure answers the error of the kernel.
                    async fn chmod_held(
                        &self,
                        fd: RawFd,
                        mode: u32,
                    ) -> Result<()> {
                        let proc =
                            self.proc_fd().await?.join(&alloc::format!("{fd}"));
                        // SAFETY: the procfs entry of `fd` names the pinned
                        // inode and PathBuf supplies its ending NUL.
                        let moded = unsafe {
                            fchmodat(HERE, proc.as_ptr(), mode, 0)
                        };
                        if moded != 0 {
                            return Err(Error::last_os_error());
                        }
                        Ok(())
                    }
                }
            }
            target_os = "macos" => {
                use self::consts::VOLUME;

                impl Controller {
                    /// Gives the entry of the descriptor `fd` the rights of
                    /// `mode` through fchmod(2); a failure answers the error
                    /// of the kernel.
                    async fn chmod_held(
                        &self,
                        fd: RawFd,
                        mode: u32,
                    ) -> Result<()> {
                        // SAFETY: `fd` is an open descriptor held past the
                        // call.
                        if unsafe { fchmod(fd, mode.low_half()) } != 0 {
                            return Err(Error::last_os_error());
                        }
                        Ok(())
                    }

                    /// The descriptor of the parent directory of `path`, opened
                    /// link-free in one open(2) of the whole prefix (the root
                    /// of an absolute path, the working directory of a relative
                    /// one, each the controller's own past the volume a user
                    /// writes under) `O_SEARCH | O_NOFOLLOW_ANY | O_CLOEXEC`,
                    /// and the name of its last component: a symbolic link a
                    /// user swaps in for any parent directory after the drive
                    /// looks the path up answers `ELOOP` and no make or remove
                    /// reaches beyond the drive. A failure answers the error of
                    /// the kernel.
                    async fn parent(
                        path: &PathBuf,
                    ) -> Result<(OwnedFd, PathBuf)> {
                        let bytes = path.as_bytes();
                        let cut =
                            bytes.iter().rposition(|&b| b == consts::SEPARATOR);
                        let (name, prefix) = match cut {
                            Some(cut) => (&bytes[cut + 1..], &bytes[..cut]),
                            None => (bytes, &bytes[..0]),
                        };
                        let (Ok(name), Ok(prefix)) =
                            (str::from_utf8(name), str::from_utf8(prefix))
                        else {
                            bail!(InvalidData, "command path outside UTF-8");
                        };
                        let name = PathBuf::try_from(name)?;
                        let prefix = match (bytes.first(), prefix) {
                            (Some(&consts::SEPARATOR), "") => "/",
                            (_, "") => ".",
                            (_, prefix) => prefix,
                        };
                        let prefix = PathBuf::try_from(prefix)?;
                        // SAFETY: `prefix` names a C string that lives past
                        // the call.
                        let fd =
                            unsafe { open(prefix.as_ptr(), consts::WALK_OPEN) };
                        if fd < 0 {
                            return Err(Error::last_os_error());
                        }
                        // SAFETY: `open` answered a fresh descriptor this owns.
                        let dir = unsafe { OwnedFd::from_raw_fd(fd) }?;
                        Ok((dir, name))
                    }

                    /// Runs `work` on the entry `path` beneath the descriptor
                    /// of its parent, which `parent` opens link-free: `work`
                    /// takes the path of the entry under the volfs entry of
                    /// that directory, `/.vol/<device>/<inode>`, which fstat(2)
                    /// of the descriptor answers, so every eDMA work of
                    /// wasm-direct-core and every os item on it resolves the
                    /// parent from the very directory held open, and a
                    /// symbolic link a user swaps in for a parent directory
                    /// after the drive looks the path up carries no command
                    /// beyond the drive; the descriptor closes once `work`
                    /// ends.
                    async fn beneath<T, W>(
                        &self,
                        path: &PathBuf,
                        work: W,
                    ) -> Result<T>
                    where
                        W: AsyncFnOnce(PathBuf) -> Result<T>,
                    {
                        let (dir, name) = Self::parent(path).await?;
                        let mut stat = MaybeUninit::<Stat>::uninit();
                        // SAFETY: `dir` holds its descriptor open past the
                        // call, and `stat` holds the whole record the call
                        // writes.
                        let stated = unsafe {
                            fstat(dir.as_raw_fd(), stat.as_mut_ptr())
                        };
                        let worked = if stated == 0 {
                            // SAFETY: the call answered zero, so the record
                            // stands whole.
                            let stat = unsafe { stat.assume_init() };
                            let (device, inode) = (stat.dev, stat.ino);
                            let name: &str = &name;
                            let held = alloc::format!(
                                "{VOLUME}/{device}/{inode}/{name}"
                            );
                            match PathBuf::try_from(held) {
                                Ok(held) => work(held).await,
                                Err(error) => Err(error),
                            }
                        } else {
                            Err(Error::last_os_error())
                        };
                        dir.close().await?;
                        worked
                    }
                }
            }
        }
    }
    windows => {
        use alloc::vec;
        use core::{ffi::c_void, ptr};

        use wasm_direct_core::{
            error::error,
            primitive::{ShortPrimitive, SplitPrimitive, U64Primitive},
        };

        use crate::os::windows::{
            CloseHandle, CreateFileW, CreateHardLinkW, CreateSymbolicLinkW,
            DeviceIoControl, GetDiskFreeSpaceExW, GetFileAttributesW, GetLastError,
            SetFileInformationByHandle,
        };

        use self::consts::{
            ALREADY_EXISTS, BACKSLASH, BASIC, BASIC_BYTES, DIRECTORY_ATTRIBUTE,
            DRIVE, END_OF_FILE, END_OF_FILE_BYTES, EPOCH, EXISTING,
            FILE_NOT_FOUND, GET_REPARSE_POINT, INVALID, INVALID_ATTRIBUTES,
            LINK_HEAD, LINK_TAG, MOUNT_POINT_HEAD, MOUNT_POINT_TAG, NAMELESS,
            PATH_NOT_FOUND, PINNED, POINT, QUERY, REPARSE_ATTRIBUTE,
            REPARSE_BYTES, SEPARATOR, SHARE, SLASH, SYMBOLIC_DIRECTORY,
            SYMBOLIC_FILE, TICK, TICKS, TRAVERSE, WRITE_ATTRIBUTES,
        };

        impl Controller {
            async fn space(&self, path: &PathBuf) -> Result<Space> {
                let path = path.replace('\\', "/");
                let path = alloc::format!("{}/", path.trim_end_matches('/'));
                let path = PathBuf::try_from(path)?;
                let work = async |path: PathBuf| {
                    let name = Self::wide(&path);
                    let (mut available, mut total, mut free) = (0, 0, 0);
                    // SAFETY: the path is NUL-terminated and each output lives
                    // through the call.
                    if unsafe {
                        GetDiskFreeSpaceExW(name.as_ptr(), &mut available, &mut total, &mut free)
                    } == 0 {
                        return Err(Self::fault(&path));
                    }
                    Ok(Space {
                        block_size: 1,
                        blocks: total,
                        free: free.min(total),
                        available: available.min(free).min(total),
                        files: 0,
                        free_files: 0,
                    })
                };
                // The trailing slash includes the directory itself in the pin.
                self.beneath(&path, work).await
            }

            /// Whether `path` itself names a directory through
            /// GetFileAttributesW, a link of a directory and a junction among
            /// them, which the `rmdir` work removes, where the `statx` work of
            /// wasm-direct-core reads each reparse point as a link.
            async fn directory(path: &PathBuf) -> Result<bool> {
                let name = Self::wide(path);
                // SAFETY: `name` ends in a zero and lives past the call.
                let attributes = unsafe { GetFileAttributesW(name.as_ptr()) };
                if attributes == INVALID_ATTRIBUTES {
                    return Err(Self::fault(path));
                }
                Ok(attributes & DIRECTORY_ATTRIBUTE != 0)
            }

            /// The error of the last failed call of this thread on `name`: a
            /// taken name answers `AlreadyExists`, an absent file or
            /// directory `NotFound`, and every other failure, a file without
            /// a reparse point among them, `InvalidInput`.
            fn fault(name: &str) -> Error {
                // SAFETY: GetLastError reads the error of this thread.
                match unsafe { GetLastError() } {
                    ALREADY_EXISTS => error!(AlreadyExists, "{name:?} taken"),
                    FILE_NOT_FOUND | PATH_NOT_FOUND => {
                        error!(NotFound, "{name:?} absent")
                    }
                    status => error!(InvalidInput, "{name:?}, status {status}"),
                }
            }

            /// Gives the file at `path` the second name `target` through
            /// CreateHardLinkW; a failure answers the kind of its error.
            fn link(path: &PathBuf, target: &PathBuf) -> Result<()> {
                let (existing, name) = (Self::wide(path), Self::wide(target));
                // SAFETY: both names end in a zero and live past the call.
                let linked = unsafe {
                    CreateHardLinkW(
                        name.as_ptr(),
                        existing.as_ptr(),
                        ptr::null_mut(),
                    )
                };
                if linked == 0 {
                    return Err(Self::fault(target));
                }
                Ok(())
            }

            /// Opens `path` itself under `access` and `share` through
            /// CreateFileW: a link and a junction answer for their own
            /// reparse point and a directory opens too, where the open of
            /// wasm-direct-core reaches the target of a link; a failure
            /// answers the kind of its error.
            fn open(
                path: &PathBuf,
                access: u32,
                share: u32,
            ) -> Result<*mut c_void> {
                let name = Self::wide(path);
                // SAFETY: `name` ends in a zero and lives past the call.
                let handle = unsafe {
                    CreateFileW(
                        name.as_ptr(),
                        access,
                        share,
                        ptr::null_mut(),
                        EXISTING,
                        POINT,
                        ptr::null_mut(),
                    )
                };
                if handle.addr() == INVALID {
                    return Err(Self::fault(path));
                }
                Ok(handle)
            }

            /// The UTF-16 units of `name` with its closing zero, each slash a
            /// backslash, the one delimiter a link target of Windows opens
            /// through.
            fn wide(name: &str) -> Vec<u16> {
                let unit = |unit| if unit == SLASH { BACKSLASH } else { unit };
                name.encode_utf16().map(unit).chain([0]).collect()
            }

            // 교시: "Unsupported, Other 같은 코드는 STATUS.md 에서 각각
            // 부재/구현중 상태가 아니라면 사용할 수 없다."
            /// Answers `Unsupported` while the Windows drive stands 부재: a
            /// FIFO of Windows takes its own form beside the drive.
            fn fifo(path: &PathBuf, mode: u32) -> Result<()> {
                bail!(Unsupported, "FIFO {path:?} of mode {mode:o}")
            }

            /// Makes the file `path` through the create of wasm-direct-core
            /// and leaves its rights as Windows hands them down: each entry
            /// takes the access list its directory passes on, so the owner
            /// and the mode of a command name nothing on Windows.
            async fn create(path: &PathBuf, _: u64, _: u32) -> Result<()> {
                File::create(path, PARENTS).await?.close().await
            }

            /// Runs `work` on `path` with each directory of its parent held
            /// open through `pin`, so no user renames, removes or swaps a
            /// directory of the path for a link or a junction while `work`
            /// runs, and a directory that stands as a reparse point answers
            /// `NotADirectory` with zero work; the handles close once `work`
            /// ends.
            async fn beneath<T, W>(&self, path: &PathBuf, work: W) -> Result<T>
            where
                W: AsyncFnOnce(PathBuf) -> Result<T>,
            {
                let mut held = Vec::new();
                let worked = match Self::pin(path, &mut held) {
                    Ok(()) => work(path.clone()).await,
                    Err(error) => Err(error),
                };
                for handle in held {
                    // SAFETY: `pin` opened `handle`, and nothing else closes
                    // it.
                    unsafe { CloseHandle(handle) };
                }
                worked
            }

            /// Opens into `held` each directory of the parent of `path` from
            /// the start down, the root of a drive and the working directory
            /// as they stand, through `open` under `TRAVERSE` and `PINNED`,
            /// which hold the directory itself against a rename and a remove,
            /// and reads its attributes through GetFileAttributesW once it
            /// stands held: a reparse point, a link or a junction a user put
            /// in the place of the directory, answers `NotADirectory`, and a
            /// failure answers the kind of its error.
            fn pin(path: &PathBuf, held: &mut Vec<*mut c_void>) -> Result<()> {
                for (end, _) in path.match_indices(SEPARATOR) {
                    let directory = &path[..end];
                    if directory.is_empty() || directory.ends_with(DRIVE) {
                        continue;
                    }
                    let directory = PathBuf::try_from(directory)?;
                    held.push(Self::open(&directory, TRAVERSE, PINNED)?);
                    let name = Self::wide(&directory);
                    // SAFETY: `name` ends in a zero and lives past the call.
                    let attributes =
                        unsafe { GetFileAttributesW(name.as_ptr()) };
                    if attributes == INVALID_ATTRIBUTES {
                        return Err(Self::fault(&directory));
                    }
                    if attributes & REPARSE_ATTRIBUTE != 0 {
                        bail!(NotADirectory, "{directory:?}, a reparse point");
                    }
                }
                Ok(())
            }

            /// Leaves the rights of a directory as Windows hands them down.
            async fn own_directory(_: &PathBuf, _: u64, _: u32) -> Result<()> {
                Ok(())
            }

            /// Leaves the rights of a FIFO as Windows hands them down; the
            /// Windows FIFO stands 부재 beside the drive.
            async fn own_fifo(_: &PathBuf, _: u64, _: u32) -> Result<()> {
                Ok(())
            }

            /// Leaves the rights of a socket as Windows hands them down.
            async fn own_socket(
                &self,
                _: &PathBuf,
                _: u64,
                _: u32,
            ) -> Result<()> {
                Ok(())
            }

            /// Leaves the owner of a symbolic link as Windows hands it down.
            async fn own_symlink(_: &PathBuf, _: u64) -> Result<()> {
                Ok(())
            }

            /// Leaves the rights of an entry as Windows hands them down, the
            /// record of each Windows entry naming no owner, so the drive
            /// answers every right for it.
            async fn set_mode(
                &self,
                _: &PathBuf,
                _: u32,
                _: u32,
            ) -> Result<()> {
                Ok(())
            }

            /// Leaves the owner of an entry as Windows hands it down.
            async fn set_owner(_: &PathBuf, _: u64, _: u32) -> Result<()> {
                Ok(())
            }

            /// The owner of an entry of Windows: `u32::MAX` in both halves,
            /// since a Windows volume names its owners in access lists and no
            /// user and group of unix, so the drive gives each entry to the
            /// user who asks.
            fn owner(_: &PathBuf) -> Result<u64> {
                Ok(NAMELESS)
            }

            /// Sets the end of `file` at `size` bytes through
            /// SetFileInformationByHandle: the bytes past it leave and a
            /// larger size reads as zeros.
            fn resize(file: &File, size: i64) -> Result<()> {
                let handle = file.as_raw_fd().cast_unsigned().to_usize();
                // SAFETY: `file` holds its handle open past the call, and
                // `size` is the one field of a `FILE_END_OF_FILE_INFO`.
                let resized = unsafe {
                    SetFileInformationByHandle(
                        ptr::without_provenance_mut(handle),
                        END_OF_FILE,
                        (&raw const size).cast(),
                        END_OF_FILE_BYTES,
                    )
                };
                if resized == 0 {
                    bail!(InvalidInput, "size {size}, status {resized}");
                }
                Ok(())
            }

            /// The metadata of `path` itself through the `statx` work of
            /// wasm-direct-core, which opens a reparse point itself: a link
            /// and a junction answer the bytes of their target as their size,
            /// as on unix, and a reparse point of another kind keeps the size
            /// `statx` answers.
            async fn stat(path: &PathBuf) -> Result<FileMetadata> {
                let metadata = builtins::fs::statx(path).await?;
                if !matches!(metadata.ty(), FileType::Symlink) {
                    return Ok(metadata);
                }
                let Ok(target) = Self::target(path).await else {
                    return Ok(metadata);
                };
                let size = target.len().to_u64();
                Ok(FileMetadata { size, ..metadata })
            }

            /// Makes the symbolic link `path` to `target` through
            /// CreateSymbolicLinkW, each slash of the target a backslash, the
            /// target otherwise the text its maker wrote: a link of a
            /// directory when the `statx` work of wasm-direct-core reads a
            /// directory at the target beside the link, so a program of
            /// Windows walks into it, and a link of a file otherwise; a
            /// failure answers the kind of its error.
            async fn symlink(target: &PathBuf, path: &PathBuf) -> Result<()> {
                let place = match path.parent() {
                    Some(parent) => PathBuf::try_from(parent)?.join(target),
                    None => target.clone(),
                };
                let flags = match builtins::fs::statx(&place).await {
                    Ok(metadata)
                        if matches!(metadata.ty(), FileType::Directory) =>
                    {
                        SYMBOLIC_DIRECTORY
                    }
                    _ => SYMBOLIC_FILE,
                };
                let (target, link) = (Self::wide(target), Self::wide(path));
                // SAFETY: both names end in a zero and live past the call.
                let made = unsafe {
                    CreateSymbolicLinkW(link.as_ptr(), target.as_ptr(), flags)
                };
                if made == 0 {
                    return Err(Self::fault(path));
                }
                Ok(())
            }

            /// The target of the link or the junction `path`: the print name
            /// of its reparse point through `FSCTL_GET_REPARSE_POINT`, each
            /// backslash a slash, the delimiter of every path of
            /// wasm-direct-core; a file without a reparse point and a reparse
            /// point of another kind answer `InvalidInput`.
            async fn target(path: &PathBuf) -> Result<PathBuf> {
                let handle = Self::open(path, QUERY, SHARE)?;
                let mut words = vec![0_u16; REPARSE_BYTES.to_usize() / 2];
                let mut bytes = 0;
                // SAFETY: `handle` stands open past the call, and `words`
                // holds the `REPARSE_BYTES` bytes the call writes at most.
                let read = unsafe {
                    DeviceIoControl(
                        handle,
                        GET_REPARSE_POINT,
                        ptr::null(),
                        0,
                        words.as_mut_ptr().cast(),
                        REPARSE_BYTES,
                        &raw mut bytes,
                        ptr::null_mut(),
                    )
                };
                let fault = (read == 0).then(|| Self::fault(path));
                // SAFETY: `open` answered `handle`, and nothing else holds it.
                unsafe { CloseHandle(handle) };
                if let Some(fault) = fault {
                    return Err(fault);
                }
                let head = match u32::from_halves(words[1], words[0]) {
                    LINK_TAG => LINK_HEAD,
                    MOUNT_POINT_TAG => MOUNT_POINT_HEAD,
                    tag => bail!(InvalidInput, "reparse point {tag:#x}"),
                };
                let start = head + usize::from(words[6]) / 2;
                let end = start + usize::from(words[7]) / 2;
                let Some(name) = words.get(start..end) else {
                    bail!(InvalidData, "print name past {bytes} bytes");
                };
                let unit = |&unit| if unit == BACKSLASH { SLASH } else { unit };
                let units: Vec<u16> = name.iter().map(unit).collect();
                let Ok(target) = String::from_utf16(&units) else {
                    bail!(InvalidData, "target of {path:?} outside UTF-16");
                };
                PathBuf::try_from(&*target)
            }

            /// Sets the last write time of `path` itself to `secs` seconds
            /// and `nsecs` nanoseconds through SetFileInformationByHandle on
            /// its own handle, every other time and the attributes as they
            /// stand, so a link takes the time on itself and leaves its
            /// target; a time at or before 1601-01-01 answers `InvalidInput`.
            async fn time(path: &PathBuf, secs: i64, nsecs: u32) -> Result<()> {
                let write = secs
                    .saturating_mul(TICKS)
                    .saturating_add(i64::from(nsecs) / TICK)
                    .saturating_add(EPOCH);
                if write < 1 {
                    bail!(InvalidInput, "time {secs}.{nsecs} before 1601");
                }
                let handle = Self::open(path, WRITE_ATTRIBUTES, SHARE)?;
                let info = [0, 0, write, 0, 0];
                // SAFETY: `handle` stands open past the call, and `info` is a
                // `FILE_BASIC_INFO` with every zero left as it stands.
                let timed = unsafe {
                    SetFileInformationByHandle(
                        handle,
                        BASIC,
                        (&raw const info).cast(),
                        BASIC_BYTES,
                    )
                };
                // SAFETY: `open` answered `handle`, and nothing else holds it.
                unsafe { CloseHandle(handle) };
                if timed == 0 {
                    bail!(InvalidInput, "time {secs}.{nsecs}, status {timed}");
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod cases {
    use alloc::vec::Vec;

    use wasm_direct_core::{
        RuntimeBuilder,
        default::TryDefault,
        error::{ErrorKind, bail},
        path::PathBuf,
        result::Result,
        sys::device::nvme::squeue::NvmeCommandOpcode,
    };

    use crate::{command::Command, completion::Completion, record::Record};

    use super::{Controller, consts::KEEP};

    /// Answers one command of `opcode` over `path`, each of its paths
    /// through `reach`, and answers its completion message.
    async fn ask<R>(
        reach: &R,
        opcode: NvmeCommandOpcode,
        path: &str,
        offset: u64,
        length: u32,
        data: &[u8],
    ) -> Vec<u8>
    where
        R: AsyncFn(PathBuf) -> Result<PathBuf>,
    {
        let mut message = Vec::new();
        Command::new(opcode, 7, path, offset, length, data)
            .unwrap()
            .encode(&mut message);
        let mut completion = Vec::new();
        let mut controller = Controller::default();
        controller
            .answer(&message, &mut completion, reach)
            .await
            .unwrap();
        controller.close().await.unwrap();
        completion
    }

    /// Each command of a mount runs on a directory of the working directory
    /// of the case: the directory and a file come to be, two writes and two
    /// reads through one controller land at their offsets, the second of
    /// each through the file of the first, a read answers the bytes from its
    /// offset up to its length and short at the end of the file, a stat and a
    /// listing answer the size, a resize cuts the file and then extends it with
    /// zeros, a size past `i64::MAX` answers the fault `InvalidInput`, a time
    /// set on the file and on the directory reads back in their stat, a time
    /// set on an absent entry of the directory answers the fault `NotFound` the
    /// kernel gives, a second name
    /// reads the bytes of the file and a second link to it answers
    /// `AlreadyExists`, a rename moves
    /// the file, a flush stands, and a remove ends
    /// the file and the directory; a reach that places the file at the
    /// directory gives its stat and its listed entry the metadata of the
    /// directory, and a fault of the reach answers its kind; a command on
    /// an absent path answers the fault `NotFound` with zero data, and a
    /// message out of form answers `InvalidData` and appends nothing.
    #[test]
    fn commands_of_a_mount() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let same = async |path: PathBuf| -> Result<PathBuf> { Ok(path) };
            let placed = async |path: PathBuf| {
                let at: &str = &path;
                match at {
                    ".mount/b.bin" => PathBuf::try_from(".mount"),
                    _ => Ok(path),
                }
            };
            let lost = async |_: PathBuf| -> Result<PathBuf> {
                bail!(NotFound, "a path without its place")
            };
            let ok = |message: &Vec<u8>| {
                let completion = Completion::decode(message).unwrap();
                assert_eq!(completion.cid(), 7);
                completion.status().unwrap();
                Vec::from(completion.data())
            };
            let (directory, file) = (".mount", ".mount/a.bin");
            let renamed = ".mount/b.bin";
            ok(&ask(&same, Command::DIRECTORY, directory, KEEP, 0o750, &[])
                .await);
            ok(&ask(&same, Command::CREATE, file, KEEP, 0o640, &[]).await);
            let mut held = Controller::default();
            let asks = [
                (Command::WRITE, 0, 0, &b"hello"[..]),
                (Command::WRITE, 5, 0, b" mount"),
                (Command::TIMES, 1_600_000_000, 0, b""),
                (Command::READ, 6, 3, b""),
                (Command::READ, 0, 5, b""),
            ];
            let mut answers = Vec::new();
            for (opcode, offset, length, data) in asks {
                let (mut message, mut completion) = (Vec::new(), Vec::new());
                Command::new(opcode, 7, file, offset, length, data)
                    .unwrap()
                    .encode(&mut message);
                held.answer(&message, &mut completion, &same).await.unwrap();
                answers.push(ok(&completion));
            }
            assert_eq!(answers, [&b""[..], b"", b"", b"mou", b"hello"]);
            held.close().await.unwrap();
            let read = ask(&same, Command::READ, file, 6, 64, &[]).await;
            assert_eq!(ok(&read), b"mount");
            let stat = ok(&ask(&same, Command::STAT, file, 0, 0, &[]).await);
            let (record, rest) = Record::decode(&stat).unwrap();
            assert_eq!((record.metadata().size, record.name()), (11, ""));
            assert!(record.metadata().is_file() && rest.is_empty());
            let mtime = record.metadata().mtime.secs.cast_unsigned();
            assert_eq!(mtime, 1_600_000_000);
            ok(&ask(&same, Command::RESIZE, file, 5, 0, &[]).await);
            let read = ask(&same, Command::READ, file, 0, 64, &[]).await;
            assert_eq!(ok(&read), b"hello");
            ok(&ask(&same, Command::RESIZE, file, 8, 0, &[]).await);
            let read = ask(&same, Command::READ, file, 0, 64, &[]).await;
            assert_eq!(ok(&read), b"hello\0\0\0");
            let huge =
                ask(&same, Command::RESIZE, file, u64::MAX, 0, &[]).await;
            let fault =
                Completion::decode(&huge).unwrap().status().unwrap_err();
            assert_eq!(*fault.kind(), ErrorKind::InvalidInput);
            let time = 1_600_000_000;
            for path in [file, directory] {
                ok(&ask(&same, Command::TIMES, path, time, 500, &[]).await);
                let stat =
                    ok(&ask(&same, Command::STAT, path, 0, 0, &[]).await);
                let (record, _) = Record::decode(&stat).unwrap();
                assert_eq!(record.metadata().mtime.secs.cast_unsigned(), time);
            }
            let absent =
                ask(&same, Command::TIMES, ".mount/d.bin", time, 0, &[]);
            let fault = Completion::decode(&absent.await).unwrap().status();
            assert_eq!(*fault.unwrap_err().kind(), ErrorKind::NotFound);
            let second = ".mount/c.bin";
            let link = ask(&same, Command::LINK, file, 0, 0, second.as_bytes());
            ok(&link.await);
            let read = ask(&same, Command::READ, second, 0, 64, &[]).await;
            assert_eq!(ok(&read), b"hello\0\0\0");
            let taken =
                ask(&same, Command::LINK, file, 0, 0, second.as_bytes());
            let taken = taken.await;
            let fault = Completion::decode(&taken).unwrap().status();
            assert_eq!(*fault.unwrap_err().kind(), ErrorKind::AlreadyExists);
            ok(&ask(&same, Command::REMOVE, second, 0, 0, &[]).await);
            ok(&ask(&same, Command::RENAME, file, 0, 0, renamed.as_bytes())
                .await);
            ok(&ask(&same, Command::FLUSH, renamed, 0, 0, &[]).await);
            let listing =
                ok(&ask(&same, Command::LIST, directory, 0, 0, &[]).await);
            let (record, rest) = Record::decode(&listing).unwrap();
            assert_eq!((record.metadata().size, record.name()), (8, "b.bin"));
            assert!(rest.is_empty());
            let stat = ask(&placed, Command::STAT, renamed, 0, 0, &[]).await;
            let stat = ok(&stat);
            let (record, _) = Record::decode(&stat).unwrap();
            assert!(record.metadata().is_dir());
            let listing = ask(&placed, Command::LIST, directory, 0, 0, &[]);
            let listing = ok(&listing.await);
            let (record, _) = Record::decode(&listing).unwrap();
            assert!(record.metadata().is_dir() && record.name() == "b.bin");
            let lost = ask(&lost, Command::STAT, renamed, 0, 0, &[]).await;
            let fault = Completion::decode(&lost).unwrap().status();
            assert_eq!(*fault.unwrap_err().kind(), ErrorKind::NotFound);
            ok(&ask(&same, Command::REMOVE, renamed, 0, 0, &[]).await);
            ok(&ask(&same, Command::REMOVE, directory, 0, 0, &[]).await);

            let absent = ask(&same, Command::READ, file, 0, 4, &[]).await;
            let completion = Completion::decode(&absent).unwrap();
            let fault = completion.status().unwrap_err();
            assert_eq!(*fault.kind(), ErrorKind::NotFound);
            assert!(completion.data().is_empty());
            let (mut completion, mut controller) =
                (Vec::new(), Controller::default());
            let fault =
                controller.answer(&[0; 63], &mut completion, &same).await;
            assert_eq!(*fault.unwrap_err().kind(), ErrorKind::InvalidData);
            assert!(completion.is_empty());
        })
    }

    /// The symbolic links of a mount: a link to a file, a link to an absent
    /// path and a link to a directory come to be, each answers its target as
    /// it was written, a stat and a listing answer each link itself (the
    /// kind of a link, the bytes of its target as its size), a read through
    /// a link answers the fault the kernel gives a link under `O_NOFOLLOW`
    /// and the bytes of its target on Windows, a listing through the link of
    /// a directory answers `NotADirectory` on Linux, which opens the
    /// directory itself link-free under `O_DIRECTORY | O_NOFOLLOW`, the
    /// fault of `ELOOP` on macOS, which opens it under `O_NOFOLLOW_ANY`, and
    /// the entries of the directory on Windows, a read of an entry beyond
    /// the link of a directory answers `NotADirectory` on Linux and Windows,
    /// whose walk meets a link or a reparse point in the place of a parent
    /// directory, and the fault of `ELOOP` on macOS, a time set on a
    /// link leaves the time of its target, a link at a taken name answers
    /// `AlreadyExists`, the target of a file answers `InvalidInput`, and a
    /// remove ends each link, the dangling one and the one of a directory
    /// too, and leaves its target.
    #[test]
    fn links_of_a_mount() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let same = async |path: PathBuf| -> Result<PathBuf> { Ok(path) };
            let ok = |message: &Vec<u8>| {
                let completion = Completion::decode(message).unwrap();
                completion.status().unwrap();
                Vec::from(completion.data())
            };
            let fault = |message: &Vec<u8>| {
                let completion = Completion::decode(message).unwrap();
                *completion.status().unwrap_err().kind()
            };
            let (directory, file) = (".links", ".links/a.bin");
            let (link, dangling) = (".links/b", ".links/c");
            let (folder, inner, entry) = (".links/f", ".links/g", ".links/g/h");
            let time = 1_600_000_000;
            ok(&ask(&same, Command::DIRECTORY, directory, KEEP, 0o750, &[])
                .await);
            ok(&ask(&same, Command::CREATE, file, KEEP, 0o640, &[]).await);
            ok(&ask(&same, Command::WRITE, file, 0, 0, b"linked").await);
            ok(&ask(&same, Command::TIMES, file, time, 0, &[]).await);
            ok(&ask(&same, Command::DIRECTORY, inner, KEEP, 0o750, &[]).await);
            ok(&ask(&same, Command::CREATE, entry, KEEP, 0o640, &[]).await);
            let links = [(link, "a.bin"), (dangling, "d/e"), (folder, "g")];
            for (path, target) in links {
                let target = target.as_bytes();
                ok(&ask(&same, Command::SYMLINK, path, KEEP, 0, target).await);
                let read = ask(&same, Command::READLINK, path, 0, 0, &[]);
                assert_eq!(ok(&read.await), target);
                let stat = ask(&same, Command::STAT, path, 0, 0, &[]);
                let stat = ok(&stat.await);
                let (record, _) = Record::decode(&stat).unwrap();
                assert!(record.metadata().is_symlink());
                let size = u64::try_from(target.len()).unwrap();
                assert_eq!(record.metadata().size, size);
            }
            let read = ask(&same, Command::READ, link, 0, 64, &[]).await;
            cfg_select! {
                windows => {
                    assert_eq!(ok(&read), b"linked");
                }
                _ => {
                    assert_eq!(fault(&read), ErrorKind::Other);
                }
            }
            let through = ask(&same, Command::LIST, folder, 0, 0, &[]).await;
            cfg_select! {
                target_os = "linux" => {
                    assert_eq!(fault(&through), ErrorKind::NotADirectory);
                }
                target_os = "macos" => {
                    assert_eq!(fault(&through), ErrorKind::Other);
                }
                _ => {
                    let through = ok(&through);
                    let (record, rest) = Record::decode(&through).unwrap();
                    assert_eq!((record.name(), rest.len()), ("h", 0));
                }
            }
            let beyond = ".links/f/h";
            let beyond = ask(&same, Command::READ, beyond, 0, 64, &[]).await;
            cfg_select! {
                target_os = "macos" => {
                    assert_eq!(fault(&beyond), ErrorKind::Other);
                }
                _ => {
                    assert_eq!(fault(&beyond), ErrorKind::NotADirectory);
                }
            }
            ok(&ask(&same, Command::TIMES, link, time + 1, 0, &[]).await);
            let stat = ok(&ask(&same, Command::STAT, file, 0, 0, &[]).await);
            let (record, _) = Record::decode(&stat).unwrap();
            assert_eq!(record.metadata().mtime.secs.cast_unsigned(), time);
            let listing = ask(&same, Command::LIST, directory, 0, 0, &[]);
            let listing = ok(&listing.await);
            let (mut records, mut links) = (&listing[..], 0);
            while let Ok((record, rest)) = Record::decode(records) {
                links += usize::from(record.metadata().is_symlink());
                records = rest;
            }
            assert_eq!(links, 3);
            let taken =
                ask(&same, Command::SYMLINK, link, KEEP, 0, b"a.bin").await;
            assert_eq!(fault(&taken), ErrorKind::AlreadyExists);
            let plain = ask(&same, Command::READLINK, file, 0, 0, &[]);
            assert_eq!(fault(&plain.await), ErrorKind::InvalidInput);
            for path in [link, dangling, folder, entry, inner] {
                ok(&ask(&same, Command::REMOVE, path, 0, 0, &[]).await);
            }
            let read = ask(&same, Command::READ, file, 0, 64, &[]).await;
            assert_eq!(ok(&read), b"linked");
            ok(&ask(&same, Command::REMOVE, file, 0, 0, &[]).await);
            ok(&ask(&same, Command::REMOVE, directory, 0, 0, &[]).await);
        })
    }

    cfg_select! {
        unix => {
            use wasm_direct_core::primitive::SplitPrimitive;

            use super::consts::SOCKET;

            /// The rights and the owner of an entry that stands: a mode of
            /// its owner lands on a file and on a directory and reads back in
            /// their stat, an owner of its own group lands, and a mode or an
            /// owner another user asks answers `PermissionDenied` with the
            /// file keeping its rights and its owner, as a path a user
            /// swapped after the kernel admitted the request answers.
            #[test]
            fn rights_of_a_mount() {
                let builder = RuntimeBuilder::try_default().unwrap();
                let runtime = builder.build_local().unwrap();
                runtime.block_on(async {
                    let same =
                        async |path: PathBuf| -> Result<PathBuf> { Ok(path) };
                    let status =
                        async |opcode: NvmeCommandOpcode,
                               path: &str,
                               offset: u64,
                               length: u32| {
                            let message =
                                ask(&same, opcode, path, offset, length, &[])
                                    .await;
                            let completion =
                                Completion::decode(&message).unwrap();
                            completion.status().map_err(|error| *error.kind())
                        };
                    let stat = async |path: &str| {
                        let message =
                            ask(&same, Command::STAT, path, 0, 0, &[]).await;
                        let completion = Completion::decode(&message).unwrap();
                        completion.status().unwrap();
                        let (record, _) =
                            Record::decode(completion.data()).unwrap();
                        (record.metadata().mode, record.owner())
                    };
                    let (directory, file) = (".rights", ".rights/a");
                    let made =
                        status(Command::DIRECTORY, directory, KEEP, 0o755);
                    assert_eq!(made.await, Ok(()));
                    let made = status(Command::CREATE, file, KEEP, 0o100_644);
                    assert_eq!(made.await, Ok(()));
                    let (_, owner) = stat(file).await;
                    let (user, group) = (owner.high_half(), owner.low_half());
                    let asker = u64::from_halves(user, 0);
                    let other = u64::from_halves(user + 1, 0);
                    let kept = u64::from_halves(u32::MAX, group);
                    let denied = Err(ErrorKind::PermissionDenied);
                    let set = status(Command::MODE, file, asker, 0o750);
                    assert_eq!(set.await, Ok(()));
                    let set = status(Command::MODE, directory, asker, 0o700);
                    assert_eq!(set.await, Ok(()));
                    let set = status(Command::OWNER, file, kept, user);
                    assert_eq!(set.await, Ok(()));
                    let set = status(Command::MODE, file, other, 0o777);
                    assert_eq!(set.await, denied);
                    let set = status(Command::OWNER, file, kept, user + 1);
                    assert_eq!(set.await, denied);
                    assert_eq!(stat(file).await, (0o100_750, owner));
                    assert_eq!(stat(directory).await.0, 0o040_700);
                    let removed = status(Command::REMOVE, file, 0, 0);
                    assert_eq!(removed.await, Ok(()));
                    let removed = status(Command::REMOVE, directory, 0, 0);
                    assert_eq!(removed.await, Ok(()));
                })
            }

            /// The special files and the rights of a mount: a directory, a
            /// file, a FIFO and a socket come to be with the rights of their
            /// command past the umask of the process (a socket of macOS with
            /// the rights of its bind), a stat answers the kind and the rights
            /// of each and a listing the kind of each entry, a hard link a
            /// user put in place of a FIFO or a symbolic link answers
            /// `AlreadyExists` with its file keeping its rights, a FIFO at a
            /// taken name answers `AlreadyExists` and a socket there
            /// `AddrInUse`, and a remove ends each.
            #[test]
            fn nodes_of_a_mount() {
                let builder = RuntimeBuilder::try_default().unwrap();
                let runtime = builder.build_local().unwrap();
                runtime.block_on(async {
                    let same =
                        async |path: PathBuf| -> Result<PathBuf> { Ok(path) };
                    let ok = |message: &Vec<u8>| {
                        let completion = Completion::decode(message).unwrap();
                        completion.status().unwrap();
                        Vec::from(completion.data())
                    };
                    let (directory, file) = (".nodes", ".nodes/c");
                    let nodes = [
                        (
                            ".nodes/a",
                            0o010_666,
                            ErrorKind::AlreadyExists,
                            u32::MAX,
                        ),
                        (".nodes/b", 0o140_666, ErrorKind::AddrInUse, SOCKET),
                    ];
                    ok(&ask(
                        &same,
                        Command::DIRECTORY,
                        directory,
                        KEEP,
                        0o777,
                        &[],
                    )
                    .await);
                    ok(&ask(
                        &same,
                        Command::CREATE,
                        file,
                        KEEP,
                        0o100_666,
                        &[],
                    )
                    .await);
                    for (path, mode) in
                        [(directory, 0o040_777), (file, 0o100_666)]
                    {
                        let stat = ask(&same, Command::STAT, path, 0, 0, &[]);
                        let stat = ok(&stat.await);
                        let (record, _) = Record::decode(&stat).unwrap();
                        assert_eq!(record.metadata().mode, mode);
                    }
                    let twin = ".nodes/d";
                    let second = twin.as_bytes();
                    ok(&ask(&same, Command::LINK, file, 0, 0, second).await);
                    let swap = PathBuf::try_from(twin).unwrap();
                    let fifo = Controller::own_fifo(&swap, KEEP, 0o010_666);
                    let link = Controller::own_symlink(&swap, KEEP);
                    for swapped in [fifo.await, link.await] {
                        let kind = *swapped.unwrap_err().kind();
                        assert_eq!(kind, ErrorKind::AlreadyExists);
                    }
                    let stat = ask(&same, Command::STAT, file, 0, 0, &[]);
                    let stat = ok(&stat.await);
                    let (record, _) = Record::decode(&stat).unwrap();
                    assert_eq!(record.metadata().mode, 0o100_666);
                    ok(&ask(&same, Command::REMOVE, twin, 0, 0, &[]).await);
                    for (path, mode, kind, kept) in nodes {
                        ok(&ask(&same, Command::NODE, path, KEEP, mode, &[])
                            .await);
                        let stat = ask(&same, Command::STAT, path, 0, 0, &[]);
                        let stat = ok(&stat.await);
                        let (record, _) = Record::decode(&stat).unwrap();
                        assert_eq!(record.metadata().mode & kept, mode & kept);
                        let taken =
                            ask(&same, Command::NODE, path, KEEP, mode, &[])
                                .await;
                        let fault =
                            Completion::decode(&taken).unwrap().status();
                        assert_eq!(*fault.unwrap_err().kind(), kind);
                    }
                    let listing =
                        ask(&same, Command::LIST, directory, 0, 0, &[]);
                    let listing = ok(&listing.await);
                    let (mut records, mut kinds) = (&listing[..], Vec::new());
                    while let Ok((record, rest)) = Record::decode(records) {
                        kinds.push(record.metadata().mode >> 12);
                        records = rest;
                    }
                    kinds.sort_unstable();
                    assert_eq!(kinds, [0o01, 0o10, 0o14]);
                    for path in [nodes[0].0, nodes[1].0, file] {
                        ok(&ask(&same, Command::REMOVE, path, 0, 0, &[]).await);
                    }
                    ok(&ask(&same, Command::REMOVE, directory, 0, 0, &[])
                        .await);
                })
            }
        }
        windows => {}
    }

    cfg_select! {
        any(target_os = "linux", windows) => {
            /// A listing of a directory of the machine answers each entry the
            /// case opens none of with the kind its listing names: the links
            /// `cwd`, `exe` and `root` of the first process of Linux, whose
            /// `read_link` work answers `PermissionDenied` to a user other
            /// than root, and the directory `System Volume Information` and
            /// the file `pagefile.sys` of the root of the system volume of
            /// Windows, whose `statx` work answers `PermissionDenied` and
            /// `ResourceBusy`.
            #[test]
            fn shut_entries_of_a_mount() {
                let builder = RuntimeBuilder::try_default().unwrap();
                let runtime = builder.build_local().unwrap();
                runtime.block_on(async {
                    let directory = cfg_select! {
                        windows => crate::os::windows::system_volume().unwrap(),
                        _ => {
                            use wasm_direct_host::mounts::Mounts;

                            let mounts = Mounts::read().await.unwrap();
                            mounts.procfs().unwrap().join("1")
                        }
                    };
                    let shut: &[(&str, u32)] = cfg_select! {
                        windows => &[
                            ("System Volume Information", 0o04),
                            ("pagefile.sys", 0o10),
                        ],
                        _ => &[("cwd", 0o12), ("exe", 0o12), ("root", 0o12)],
                    };
                    let same =
                        async |path: PathBuf| -> Result<PathBuf> { Ok(path) };
                    let listing =
                        ask(&same, Command::LIST, &directory, 0, 0, &[]).await;
                    let completion = Completion::decode(&listing).unwrap();
                    completion.status().unwrap();
                    let (mut records, mut kinds) =
                        (completion.data(), Vec::new());
                    while let Ok((record, rest)) = Record::decode(records) {
                        let kind = record.metadata().mode >> 12;
                        kinds.push((record.name(), kind));
                        records = rest;
                    }
                    for entry in shut {
                        assert!(kinds.contains(entry), "{entry:?} {kinds:?}");
                    }
                })
            }
        }
        _ => {}
    }
}
