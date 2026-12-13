//! The WinFsp drive of a mount on Windows.

mod consts;

use alloc::{collections::BTreeMap, format, string::String, vec, vec::Vec};
use core::{ptr, slice};

use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind, bail},
    fd::{AsRawFd, OwnedFd, RawFd},
    fs::{DIR_MODE, FILE_MODE, FileMetadata, FileOptions, FileType},
    futures::TryStreamExt,
    path::PathBuf,
    primitive::{Primitive, ShortPrimitive},
    result::Result,
    sys::device::nvme::squeue::NvmeCommandOpcode,
};
use wasm_direct_fs_websocket::{
    command::Command, completion::Completion, record::Record, space::Space,
};

use crate::{
    link::Link,
    os::windows::{
        DefineDosDeviceW, GetLastError, notify_drive_removed, program_files_x86,
        system_directory,
    },
};

use self::consts::{
    ADDRESS_AT, ALIGN, ALLOCATION, ALLOCATION_AT, ANSWER, ANSWER_SIZE,
    ATTRIBUTES, ATTRIBUTES_AT, BACKSLASH, BASIC, BUFFER_AT, CID, CLASS_AT,
    CLEANUP, CLOSE, COMPONENT, COMPONENT_AT, CONTEXT_AT, CONTROL, CREATE,
    DEFINE, DELETE, DESIRED_AT, DEVICE, DEVICE_ERROR, DIR_INFO, DIR_INFO_AT,
    DISABLE_CACHE, DISPOSITION, DISPOSITION_EX, DISPOSITION_SHIFT, END,
    END_OF_FILE, EPOCH, FAULTS, FILE_ALL_ACCESS, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_NORMAL, FILE_CREATE, FILE_CREATED, FILE_DIRECTORY_FILE,
    FILE_DOES_NOT_EXIST, FILE_EXISTS, FILE_INFO, FILE_NAME_AT,
    FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPENED, FILE_OVERWRITE,
    FILE_OVERWRITE_IF, FILE_OVERWRITTEN, FILE_SIZE_AT, FILE_SUPERSEDE,
    FILE_SUPERSEDED, FLAGS_AT, FLUSH_BUFFERS, FREE_SIZE_AT, GRANTED_AT,
    INFO_AT, INSTALL, INSTALLS, IO_STATUS_AT, KEEP, KIND_AT, LABEL_AT,
    LABEL_LENGTH_AT, LENGTH_AT, LISTED, LISTING_AT, MARKER_AT, MAXIMUM_ALLOWED,
    NAME, NAME_AT, NAME_SIZE, NANOS, OFFSET_AT, OPENED_AT, OPENED_FLAGS_AT,
    OPENED_INFO_AT, OPENED2_AT, OPTIONS_AT, OVERWRITE, PARAMETERS, PREVIOUS_AT,
    QUERY_DIRECTORY, QUERY_INFORMATION, QUERY_VOLUME_INFORMATION, READ, REMOVE,
    RENAME, RENAME_EX, REQUESTS, SECTOR, SECTOR_AT, SECTORS, SECTORS_AT,
    SERIAL_AT, SERVICE, SET_INFORMATION, SIDE, SIZE_AT, SLASH, START, STARTED,
    STATUS_AT, STOP, STOP0, SUCCESS, TARGET, TICKS, TIMES_AT, TOKEN_AT,
    TRANSACT, UNIT, VALUE_AT, VERSION, VOLUME, VOLUME_NAME, WRITE,
    WRITE_TIME_AT,
};

/// One open of a file of a volume: the path of the file at the resource and
/// the listing the pass of `QueryDirectory` on it reads.
struct Open {
    path: String,
    listing: Vec<u8>,
}

/// The files of a volume that `WinFsp::serve` answers: the link to the
/// controller with its message and completion buffers, the root of the
/// resource, and each open by the context its create answered.
struct Files {
    link: Link,
    root: String,
    message: Vec<u8>,
    completion: Vec<u8>,
    opens: BTreeMap<u64, Open>,
    next: u64,
}

// 교시: "Windows/Linux 에서의 마운트 빨리 구현해라. 마운트 드라이버는
// NVMe-over-WebSocket, FS-over-WebSocket 만 허용하고, 예외는 없다." and
// "Windows 에서는 D: 와 같이 드라이브로" and "모든 코드는 Rust 로 작성해야만
// 한다. C/C++ 등 다른 언어의 코드는 그 어떠한 형태로도 사용할 수 없다."
/// The WinFsp drive of one resource of a controller on Windows, the Windows
/// twin of the FUSE drive: the volume of the disk device of the WinFsp
/// kernel driver, opened through the eDMA open of wasm-direct-core with the
/// parameters of the volume in its name, the way the WinFsp library opens
/// it, so zero code of that library enters the process. The volume stands
/// while its handle stays open and ends with its close.
pub struct WinFsp {
    volume: OwnedFd,
    name: String,
    letter: Vec<u16>,
}

impl WinFsp {
    /// Opens a volume of the serial number `serial` on the disk device of
    /// the WinFsp driver of the newest side-by-side install, read-only as
    /// every user of the machine opens that device, reads the name the
    /// driver gave it and tells the driver the volume takes requests (one
    /// transact of zero answers and zero requests, the `Transact0` of the
    /// WinFsp library), so the creates of the volume reach `transact`.
    pub async fn open(serial: u32) -> Result<Self> {
        let identity = Self::install().await?;
        let mut name = String::from(DEVICE);
        name.push(SIDE);
        name.push_str(&identity);
        name.push_str(PARAMETERS);
        name.extend(
            Self::parameters(serial)
                .into_iter()
                .filter_map(|byte| char::from_u32(UNIT | u32::from(byte))),
        );
        let options = FileOptions::default().read_only();
        let path = PathBuf::try_from(name)?;
        let volume = match builtins::fs::open_file(&path, options).await {
            Err(error) if *error.kind() == ErrorKind::NotFound => {
                Self::start(&identity).await?;
                builtins::fs::open_file(&path, options).await?
            }
            opened => opened?,
        };
        let mut bytes = [0; NAME_SIZE];
        let fd = volume.as_raw_fd();
        let named =
            builtins::fs::device_control(fd, VOLUME_NAME, &[], &mut bytes);
        let count = match named.await {
            Ok(count) => count.to_usize(),
            Err(error) => return volume.close().await.and(Err(error)),
        };
        let ready = builtins::fs::device_control(fd, TRANSACT, &[], &mut []);
        if let Err(error) = ready.await {
            return volume.close().await.and(Err(error));
        }
        let units = bytes[..count.min(NAME_SIZE)]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|unit| u16::from_le_bytes(*unit))
            .take_while(|unit| *unit != 0);
        let name = char::decode_utf16(units)
            .filter_map(|unit| unit.ok())
            .collect();
        let letter = Vec::new();
        Ok(Self {
            volume,
            name,
            letter,
        })
    }

    /// The name the driver gave the volume (`\Device\Volume{<GUID>}`).
    pub fn name(&self) -> &str {
        &self.name
    }

    // 교시: "Windows 에서는 D: 와 같이 드라이브로" and "마운트 시 드라이브
    // 심볼 "D:" 등은 내 입장에서 편리하게 사용할 수 있는 형태를 의미한다."
    /// Names the drive `letter` (`X:`) of the volume for the logon session
    /// of the controller, the way the WinFsp library names a drive `X:`, so
    /// the drive stands until `close`.
    pub fn mount(&mut self, letter: &str) -> Result<()> {
        let point: Vec<u16> = letter.encode_utf16().chain([0]).collect();
        self.define(DEFINE, &point)?;
        self.letter = point;
        Ok(())
    }

    // 교시: "Windows/Linux 에서의 마운트 빨리 구현해라." and "모든 I/O 와
    // 프로세스 작업은 오직 eDMA 를 통해서만 가능하고, 예외는 없다."
    /// Hands the driver the answers `answers`, each an
    /// `FSP_FSCTL_TRANSACT_RSP`, and reads the requests that follow into
    /// `requests` of at least `FSP_FSCTL_TRANSACT_BUFFER_SIZEMIN` bytes
    /// (16,320), each an `FSP_FSCTL_TRANSACT_REQ` at an 8-byte boundary,
    /// answering their bytes: one eDMA control work `FSP_FSCTL_TRANSACT` on
    /// the completion port, the way the WinFsp library transacts. The
    /// driver holds the calling thread inside the transact until a request
    /// comes (`FspVolumeFastTransact` waits in `FspIoqNextPendingIrp` within
    /// the dispatch of the control, at most the one day it takes for a
    /// transact timeout of zero), and `FSP_FSCTL_TRANSACT_BATCH` and
    /// `FSP_IOCTL_TRANSACT` wait the same way: in DataPond-VM a 10 ms timer
    /// of the same runtime ticked 12 times in each 200 ms beside the three
    /// codes and once in each of their transacts of one second (a transact
    /// timeout of one second, the three in 3.83 s), so the owner of a volume
    /// runs on a thread of its own; zero `requests` bytes hand the answers
    /// back at once.
    pub async fn transact(
        &self,
        answers: &[u8],
        requests: &mut [u8],
    ) -> Result<usize> {
        let fd = self.volume.as_raw_fd();
        builtins::fs::device_control(fd, TRANSACT, answers, requests)
            .await
            .map(|count| count.to_usize())
    }

    // 교시: "Windows/Linux 에서의 마운트 빨리 구현해라. 마운트 드라이버는
    // NVMe-over-WebSocket, FS-over-WebSocket 만 허용하고, 예외는 없다." and
    // "컨트롤러는 모든 권한을 무제한으로 여므로, 권한 제어나 접근 제한 기능이
    // 존재하면 안 된다."
    /// Answers each request of the volume, each file work under the drive
    /// one FS-over-WebSocket command of `link` on the resource `root` of its
    /// controller the way the FUSE drive asks it, until `stop` ends the
    /// transact the driver holds; then closes the volume and the link. The
    /// answers of the requests of one transact leave with the next transact,
    /// the way the dispatcher of the WinFsp library hands them back; a
    /// request of a kind outside the drive answers the
    /// `STATUS_INVALID_DEVICE_REQUEST` that library answers for a kind
    /// without its operation. Every open takes every right and the cache of
    /// the driver off, so each read and write of a user reaches the
    /// controller as one command.
    pub async fn serve(self, link: Link, root: &str) -> Result<()> {
        let mut files = Files {
            link,
            root: String::from(root.trim_end_matches(SLASH)),
            message: Vec::new(),
            completion: Vec::new(),
            opens: BTreeMap::new(),
            next: 1,
        };
        let mut requests = vec![0; REQUESTS];
        let mut answers = Vec::new();
        while let Ok(count) = self.transact(&answers, &mut requests).await {
            answers.clear();
            let mut rest = requests.get(..count).unwrap_or_default();
            while let Some(size) = Files::size(rest) {
                files.answer(&rest[..size], &mut answers).await;
                let next = size.next_multiple_of(ALIGN);
                rest = rest.get(next..).unwrap_or_default();
            }
        }
        let closed = self.close().await;
        closed.and(files.link.close().await)
    }

    /// The descriptor of the volume, which `stop` takes on another thread.
    pub fn volume(&self) -> RawFd {
        self.volume.as_raw_fd()
    }

    // 교시: "제거 과정엔 종료 과정이 당연히 포함된다." and "니놈 새끼는
    // 영구히 작업을 멈추거나 블로킹 이지랄 할 권한이 없다."
    /// Stops the requests of the volume of the descriptor `volume`
    /// (`FSP_FSCTL_STOP`, one eDMA control work) from a thread beside the one
    /// that transacts on it, so a transact the driver holds ends with
    /// `STATUS_CANCELLED` and the owner of the volume goes on to `close`.
    pub async fn stop(volume: RawFd) -> Result<()> {
        builtins::fs::device_control(volume, STOP, &[], &mut [])
            .await
            .map(drop)
    }

    /// Wakes the dispatcher and lets it finish accessing the request buffers.
    /// Its subsequent close cancels the requests still pending in the driver.
    pub async fn quiesce(volume: RawFd) -> Result<()> {
        builtins::fs::device_control(volume, STOP0, &[], &mut [])
            .await
            .map(drop)
    }

    /// Removes the drive of the volume, stops its requests
    /// (`FSP_FSCTL_STOP`, one eDMA control work) the way the WinFsp library
    /// stops its dispatcher, then closes the volume, which ends it.
    pub async fn close(self) -> Result<()> {
        let removed = if self.letter.is_empty() {
            Ok(())
        } else {
            self.define(REMOVE, &self.letter)
                .map(|()| notify_drive_removed(&self.letter))
        };
        let stopped = Self::stop(self.volume()).await;
        self.volume.close().await.and(removed).and(stopped)
    }

    /// Defines or removes, by `flags`, the drive `point` (NUL-terminated
    /// UTF-16) as a link to the name of the volume; a failure answers the
    /// code of Windows in its message.
    fn define(&self, flags: u32, point: &[u16]) -> Result<()> {
        let target: Vec<u16> = self.name.encode_utf16().chain([0]).collect();
        // SAFETY: both names are NUL-terminated UTF-16 that live through
        // the call.
        if unsafe { DefineDosDeviceW(flags, point.as_ptr(), target.as_ptr()) }
            == 0
        {
            // SAFETY: the call reads a value of the calling thread alone.
            let code = unsafe { GetLastError() };
            bail!(Other, "DefineDosDeviceW {flags:#x} answered {code}");
        }
        Ok(())
    }

    // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며, OS 의존성이
    // 극도로 높은 경우 외엔 예외는 없다."
    /// Starts the driver of the install `identity`, the service
    /// `WinFsp+<identity>`, through the service control program on the eDMA
    /// process start of wasm-direct-core, as the WinFsp library starts it
    /// ahead of each volume (`src/dll/fsctl.c`, `FspFsctlStartService`): the
    /// driver starts on demand, so after a boot of the machine it stands
    /// stopped and its disk device answers `NotFound` until this start.
    async fn start(identity: &str) -> Result<()> {
        let mut service = String::from(SERVICE);
        service.push(SIDE);
        service.push_str(identity);
        let line = [START, service.as_str()];
        let directory = system_directory()?;
        let control = directory.join(CONTROL);
        let id = builtins::process::spawn(&control, &line, &directory, "", "");
        let id = id.await?;
        let ended = builtins::process::wait(id, STARTED).await;
        builtins::process::release(id).await.and(ended.map(drop))
    }

    /// The identity of the newest side-by-side install of WinFsp: the
    /// largest `sxs.<identity>` directory of `INSTALLS`, whose identity
    /// names its time of install.
    async fn install() -> Result<String> {
        let installs = program_files_x86()?.join(INSTALLS);
        let entries = builtins::fs_stream::listdir(&installs).await?;
        let entries: Vec<_> = entries.try_collect().await?;
        let identity = entries
            .iter()
            .filter_map(|entry| entry.name().ok()?.to_str().ok())
            .filter_map(|name| name.strip_prefix(INSTALL))
            .max();
        let Some(identity) = identity else {
            bail!(NotFound, "WinFsp install under {installs:?}");
        };
        Ok(String::from(identity))
    }

    /// The bytes of the parameters of a volume of `serial`
    /// (`FSP_FSCTL_VOLUME_PARAMS` of version 1): its size, the sectors, the
    /// longest name component, the serial number, the attributes and the
    /// name of the file system, every other field zero, which the driver
    /// takes for its default.
    fn parameters(serial: u32) -> [u8; VOLUME] {
        let mut bytes = [0; VOLUME];
        let mut put = |at: usize, field: &[u8]| {
            bytes[at..at + field.len()].copy_from_slice(field);
        };
        put(0, &VERSION.to_le_bytes());
        put(SECTOR_AT, &SECTOR.to_le_bytes());
        put(SECTORS_AT, &SECTORS.to_le_bytes());
        put(COMPONENT_AT, &COMPONENT.to_le_bytes());
        put(SERIAL_AT, &serial.to_le_bytes());
        put(ATTRIBUTES_AT, &ATTRIBUTES.to_le_bytes());
        for (unit, at) in NAME.encode_utf16().zip((NAME_AT..).step_by(2)) {
            put(at, &unit.to_le_bytes());
        }
        bytes
    }
}

impl Files {
    /// The size of the first request of `requests`; a request shorter than
    /// its head or longer than the bytes that hold it ends the transact.
    fn size(requests: &[u8]) -> Option<usize> {
        let size = requests.get(SIZE_AT..)?.first_chunk()?;
        let size = u16::from_le_bytes(*size).to_usize();
        (BUFFER_AT..=requests.len()).contains(&size).then_some(size)
    }

    /// Appends the answer of `request` to `answers`: its size, the kind and
    /// the hint of the request, the fields its work answers, the
    /// information of its work and its status.
    async fn answer(&mut self, request: &[u8], answers: &mut Vec<u8>) {
        let start = answers.len();
        answers.resize(start + ANSWER, 0);
        let answer = &mut answers[start..];
        Self::put(answer, SIZE_AT, &ANSWER_SIZE.to_le_bytes());
        Self::put(answer, KIND_AT, &request[KIND_AT..IO_STATUS_AT]);
        let (information, status) = match self.work(request, answer).await {
            Ok(information) => (information, SUCCESS),
            Err(error) => (0, Self::status(&error)),
        };
        Self::put(answer, IO_STATUS_AT, &information.to_le_bytes());
        Self::put(answer, STATUS_AT, &status.to_le_bytes());
    }

    /// The status of `error` that the driver takes in an answer.
    fn status(error: &Error) -> u32 {
        let status = FAULTS.iter().find(|(kind, _)| kind == error.kind());
        status.map_or(DEVICE_ERROR, |(_, status)| *status)
    }

    /// Runs the work of `request`, each file work one command of the link,
    /// writes the fields it answers into `answer`, and names the
    /// information of its answer.
    async fn work(&mut self, request: &[u8], answer: &mut [u8]) -> Result<u32> {
        let context = Self::u64_at(request, CONTEXT_AT)?;
        match Self::u32_at(request, KIND_AT)? {
            CREATE => return self.create(request, answer).await,
            OVERWRITE => {
                let path = self.path(context)?;
                self.command(Command::RESIZE, &path, 0, &[]).await?;
                self.info(&path, answer, INFO_AT).await?;
            }
            CLEANUP => {
                if Self::u32_at(request, CLASS_AT)? & DELETE != 0 {
                    let path = self.path(context)?;
                    self.command(Command::REMOVE, &path, 0, &[]).await?;
                }
            }
            CLOSE => {
                self.opens.remove(&context);
            }
            READ => return self.read(context, request).await,
            WRITE => return self.write(context, request, answer).await,
            QUERY_INFORMATION => {
                let path = self.path(context)?;
                self.info(&path, answer, INFO_AT).await?;
            }
            SET_INFORMATION => self.set(context, request, answer).await?,
            FLUSH_BUFFERS => {
                if let Ok(path) = self.path(context) {
                    self.command(Command::FLUSH, &path, 0, &[]).await?;
                    self.info(&path, answer, INFO_AT).await?;
                }
            }
            QUERY_VOLUME_INFORMATION => {
                let root = self.root.clone();
                let space = Space::decode(
                    self.ask(Command::STATFS, &root, 0, 0, &[]).await?,
                )?;
                let unit = u64::from(space.block_size);
                let total = space.blocks.saturating_mul(unit);
                let free = space.free.saturating_mul(unit);
                Self::put(answer, INFO_AT, &total.to_le_bytes());
                Self::put(answer, INFO_AT + FREE_SIZE_AT, &free.to_le_bytes());
                let label: Vec<u8> =
                    NAME.encode_utf16().flat_map(u16::to_le_bytes).collect();
                let length = Self::short(label.len()).to_le_bytes();
                Self::put(answer, INFO_AT + LABEL_LENGTH_AT, &length);
                Self::put(answer, INFO_AT + LABEL_AT, &label);
            }
            QUERY_DIRECTORY => return self.list(context, request).await,
            kind => bail!(Unsupported, "a request of the kind {kind}"),
        }
        Ok(0)
    }

    // 교시: "컨트롤러는 모든 권한을 무제한으로 여므로, 권한 제어나 접근 제한
    // 기능이 존재하면 안 된다." and "그 어떤 거부, 대기, 금지, 미지원,
    // 권한부족 따위가 코드 수준에서 존재할 수 없다."
    /// Opens or creates the file of the name of the create `request` by its
    /// disposition, the way the WinFsp library dispatches a create: the
    /// directory of the name for a rename of its target, the file itself
    /// otherwise, made through the `CREATE` or `DIRECTORY` command when the
    /// disposition makes a file the resource lacks. The open takes every
    /// right it asks, every right for `MAXIMUM_ALLOWED` as that library
    /// grants on a volume without security, beside the rights granted ahead
    /// of the file system, and its context names it in
    /// every later request; answers the information of the create.
    async fn create(
        &mut self,
        request: &[u8],
        answer: &mut [u8],
    ) -> Result<u32> {
        let path = self.name(request, FILE_NAME_AT)?;
        let options = Self::u32_at(request, OPTIONS_AT)?;
        let disposition = options >> DISPOSITION_SHIFT;
        let directory = options & FILE_DIRECTORY_FILE != 0;
        let found = self.stat(&path).await;
        let (path, information, found) = if Self::u32_at(request, FLAGS_AT)?
            & TARGET
            != 0
        {
            let end = path.rfind(SLASH).unwrap_or(path.len());
            let information = match found {
                Ok(_) => FILE_EXISTS,
                Err(_) => FILE_DOES_NOT_EXIST,
            };
            (String::from(&path[..end]), information, None)
        } else {
            match found {
                Ok(metadata) => {
                    let information = match disposition {
                        FILE_CREATE => bail!(AlreadyExists, "{path}"),
                        FILE_SUPERSEDE => FILE_SUPERSEDED,
                        FILE_OVERWRITE | FILE_OVERWRITE_IF => FILE_OVERWRITTEN,
                        _ => FILE_OPENED,
                    };
                    (path, information, Some(metadata))
                }
                Err(error)
                    if *error.kind() != ErrorKind::NotFound
                        || [FILE_OPEN, FILE_OVERWRITE]
                            .contains(&disposition) =>
                {
                    return Err(error);
                }
                Err(_) => {
                    let (opcode, mode) = if directory {
                        (Command::DIRECTORY, DIR_MODE)
                    } else {
                        (Command::CREATE, FILE_MODE)
                    };
                    self.ask(opcode, &path, KEEP, mode, &[]).await?;
                    (path, FILE_CREATED, None)
                }
            }
        };
        let metadata = match found {
            Some(metadata) => metadata,
            None => self.stat(&path).await?,
        };
        let is_directory = matches!(metadata.ty(), FileType::Directory);
        if directory && !is_directory {
            bail!(NotADirectory, "{path}");
        }
        if options & FILE_NON_DIRECTORY_FILE != 0 && is_directory {
            bail!(IsADirectory, "{path}");
        }
        let desired = Self::u32_at(request, DESIRED_AT)?;
        let asked = match desired & MAXIMUM_ALLOWED {
            0 => desired,
            _ => FILE_ALL_ACCESS,
        };
        let granted = asked | Self::u32_at(request, PREVIOUS_AT)?;
        let id = self.next;
        self.next += 1;
        let listing = Vec::new();
        self.opens.insert(id, Open { path, listing });
        Self::put(answer, OPENED_AT, &id.to_le_bytes());
        Self::put(answer, OPENED2_AT, &id.to_le_bytes());
        Self::put(answer, GRANTED_AT, &granted.to_le_bytes());
        Self::put(answer, OPENED_INFO_AT, &Self::file_info(metadata));
        Self::put(answer, OPENED_FLAGS_AT, &DISABLE_CACHE.to_le_bytes());
        Ok(information)
    }

    /// Reads the file of the open `context` through the `READ` command into
    /// the address the read `request` names and answers the bytes read; a
    /// read past the end of the file answers `STATUS_END_OF_FILE`.
    async fn read(&mut self, context: u64, request: &[u8]) -> Result<u32> {
        let path = self.path(context)?;
        let address = Self::u64_at(request, ADDRESS_AT)?.to_usize_or_max();
        let offset = Self::u64_at(request, OFFSET_AT)?;
        let length = Self::u32_at(request, LENGTH_AT)?;
        let data = self.ask(Command::READ, &path, offset, length, &[]).await?;
        let count = data.len().min(length.to_usize());
        match (count, length) {
            (0, 0) => {}
            (0, _) => bail!(UnexpectedEof, "a read at {offset} of {path}"),
            // SAFETY: the driver maps the `length` bytes at `address` into
            // the process until the answer of the request.
            _ => unsafe {
                let target = ptr::with_exposed_provenance_mut(address);
                ptr::copy_nonoverlapping(data.as_ptr(), target, count);
            },
        }
        Ok(Self::length(count))
    }

    /// Writes the bytes at the address the write `request` names to the
    /// file of the open `context` through the `WRITE` command, at the end
    /// of the file for `FILE_WRITE_TO_END_OF_FILE`, answers the information
    /// of the file and the bytes written.
    async fn write(
        &mut self,
        context: u64,
        request: &[u8],
        answer: &mut [u8],
    ) -> Result<u32> {
        let path = self.path(context)?;
        let address = Self::u64_at(request, ADDRESS_AT)?.to_usize_or_max();
        let length = Self::u32_at(request, LENGTH_AT)?;
        let offset = match Self::u64_at(request, OFFSET_AT)? {
            END => self.stat(&path).await?.size,
            offset => offset,
        };
        let data: &[u8] = match length.to_usize() {
            0 => &[],
            // SAFETY: the driver maps the `length` bytes at `address` into
            // the process until the answer of the request.
            length => unsafe {
                slice::from_raw_parts(
                    ptr::with_exposed_provenance(address),
                    length,
                )
            },
        };
        self.command(Command::WRITE, &path, offset, data).await?;
        self.info(&path, answer, INFO_AT).await?;
        Ok(length)
    }

    // 교시: "모든 wasm-direct-fs 는 콘솔에서든 탐색기에서든 명령어로든
    // 언마운트가능한 상태로 하라." and "그 어떤 거부, 대기, 금지, 미지원,
    // 권한부족 따위가 코드 수준에서 존재할 수 없다."
    /// Sets the information of the class of the set `request` on the file of
    /// the open `context`: the time of its last write through `TIMES`, its
    /// size through `RESIZE`, an allocation below its size through
    /// `RESIZE`, its removal at its cleanup, a directory with entries
    /// answering `STATUS_DIRECTORY_NOT_EMPTY`, and its new name through
    /// `RENAME`, a name that stands answering
    /// `STATUS_OBJECT_NAME_COLLISION` unless the rename replaces it; answers
    /// the information of the file.
    async fn set(
        &mut self,
        context: u64,
        request: &[u8],
        answer: &mut [u8],
    ) -> Result<()> {
        let mut path = self.path(context)?;
        match Self::u32_at(request, CLASS_AT)? {
            BASIC => {
                let time = Self::u64_at(request, WRITE_TIME_AT)?;
                if time != 0 && time != u64::MAX {
                    let unix = time.saturating_sub(EPOCH * TICKS);
                    let secs = unix / TICKS;
                    let nanos =
                        (unix % TICKS).try_to_u32().unwrap_or(0) * NANOS;
                    self.ask(Command::TIMES, &path, secs, nanos, &[]).await?;
                }
            }
            ALLOCATION => {
                let size = Self::u64_at(request, VALUE_AT)?;
                if size < self.stat(&path).await?.size {
                    self.command(Command::RESIZE, &path, size, &[]).await?;
                }
            }
            END_OF_FILE => {
                let size = Self::u64_at(request, VALUE_AT)?;
                self.command(Command::RESIZE, &path, size, &[]).await?;
            }
            DISPOSITION | DISPOSITION_EX => {
                if Self::u32_at(request, VALUE_AT)? & DELETE != 0
                    && matches!(
                        self.stat(&path).await?.ty(),
                        FileType::Directory
                    )
                    && !self
                        .ask(Command::LIST, &path, 0, 0, &[])
                        .await?
                        .is_empty()
                {
                    bail!(DirectoryNotEmpty, "{path}");
                }
            }
            RENAME | RENAME_EX => {
                let target = self.name(request, VALUE_AT)?;
                if Self::u64_at(request, TOKEN_AT)? == 0
                    && self.stat(&target).await.is_ok()
                {
                    bail!(AlreadyExists, "{target}");
                }
                self.command(Command::RENAME, &path, 0, target.as_bytes())
                    .await?;
                self.moved(&path, &target);
                path = target;
            }
            class => bail!(Unsupported, "information of the class {class}"),
        }
        self.info(&path, answer, INFO_AT).await
    }

    /// Lists the directory of the open `context` into the address the
    /// listing `request` names, one `FSP_FSCTL_DIR_INFO` per entry after the
    /// entry its marker names, and the end of the listing once every entry
    /// fits, the way `FspFileSystemAddDirInfo` of the WinFsp library adds
    /// them; a listing without a marker lists the directory again through
    /// the `LIST` command, so each pass reads one listing. Answers the bytes
    /// listed.
    async fn list(&mut self, context: u64, request: &[u8]) -> Result<u32> {
        let path = self.path(context)?;
        let address = Self::u64_at(request, ADDRESS_AT)?.to_usize_or_max();
        let length = Self::u32_at(request, LISTING_AT)?.to_usize();
        let marker = Self::units(request, MARKER_AT)?;
        if marker.is_empty() {
            let listed = self.ask(Command::LIST, &path, 0, 0, &[]).await?;
            let listed = listed.to_vec();
            if let Some(open) = self.opens.get_mut(&context) {
                open.listing = listed;
            }
        }
        let open = self.opens.get(&context);
        let mut records =
            open.map(|open| open.listing.as_slice()).unwrap_or_default();
        let mut entries = Vec::new();
        let mut after = marker.is_empty();
        let mut ended = true;
        while !records.is_empty() {
            let (record, rest) = Record::decode(records)?;
            records = rest;
            let name: Vec<u16> = record.name().encode_utf16().collect();
            if !after {
                after = name == marker;
                continue;
            }
            let size = DIR_INFO + name.len() * size_of::<u16>();
            let start = entries.len();
            if start + size.next_multiple_of(ALIGN) > length {
                ended = false;
                break;
            }
            entries.extend_from_slice(&Self::short(size).to_le_bytes());
            entries.resize(start + DIR_INFO_AT, 0);
            entries.extend_from_slice(&Self::file_info(record.metadata()));
            entries.resize(start + DIR_INFO, 0);
            entries.extend(name.iter().flat_map(|unit| unit.to_le_bytes()));
            entries.resize(start + size.next_multiple_of(ALIGN), 0);
        }
        if ended && entries.len() + LISTED.len() <= length {
            entries.extend_from_slice(&LISTED);
        }
        if !entries.is_empty() {
            // SAFETY: the driver maps the `length` bytes at `address` into
            // the process until the answer of the request, and the entries
            // stay within them.
            unsafe {
                let target = ptr::with_exposed_provenance_mut(address);
                ptr::copy_nonoverlapping(
                    entries.as_ptr(),
                    target,
                    entries.len(),
                );
            }
        }
        Ok(Self::length(entries.len()))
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
        self.link.ask(&self.message, &mut self.completion).await?;
        let completion = Completion::decode(&self.completion)?;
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

    /// Writes the `FILE_INFO` of `path` into `answer` at `at`.
    async fn info(
        &mut self,
        path: &str,
        answer: &mut [u8],
        at: usize,
    ) -> Result<()> {
        let metadata = self.stat(path).await?;
        Self::put(answer, at, &Self::file_info(metadata));
        Ok(())
    }

    // 교시: "그 어떤 거부, 대기, 금지, 미지원, 권한부족 따위가 코드 수준에서
    // 존재할 수 없다."
    /// The `FSP_FSCTL_FILE_INFO` of `metadata`: a directory or a file with no
    /// other attribute, its size, its allocation in whole sectors, and the
    /// time of its last write in every time of the file.
    fn file_info(metadata: FileMetadata) -> [u8; FILE_INFO] {
        let attributes = match metadata.ty() {
            FileType::Directory => FILE_ATTRIBUTE_DIRECTORY,
            _ => FILE_ATTRIBUTE_NORMAL,
        };
        let secs = metadata.mtime.secs.saturating_add_unsigned(EPOCH);
        let ticks = u64::try_from(secs).unwrap_or(0).saturating_mul(TICKS);
        let nanos = metadata.mtime.nsecs.cast_unsigned() / NANOS;
        let time = ticks.saturating_add(u64::from(nanos)).to_le_bytes();
        let size = metadata.size;
        let allocation = size.next_multiple_of(u64::from(SECTOR));
        let mut info = [0; FILE_INFO];
        Self::put(&mut info, 0, &attributes.to_le_bytes());
        Self::put(&mut info, ALLOCATION_AT, &allocation.to_le_bytes());
        Self::put(&mut info, FILE_SIZE_AT, &size.to_le_bytes());
        for at in TIMES_AT {
            Self::put(&mut info, at, &time);
        }
        info
    }

    /// The path at the resource of the name the `FSP_FSCTL_TRANSACT_BUF` at
    /// `at` of `request` names, each name of the volume path one name below
    /// the root, and the root itself with one slash past it, so the root of
    /// a drive such as `C:` names that root and never the working directory
    /// of that drive; a name outside UTF-16 answers `InvalidData`.
    fn name(&self, request: &[u8], at: usize) -> Result<String> {
        let Ok(name) = String::from_utf16(&Self::units(request, at)?) else {
            bail!(InvalidData, "a name outside UTF-16");
        };
        let mut path = self.root.clone();
        for name in name.split(BACKSLASH).filter(|name| !name.is_empty()) {
            path.push(SLASH);
            path.push_str(name);
        }
        if path.len() == self.root.len() {
            path.push(SLASH);
        }
        Ok(path)
    }

    /// The UTF-16 units the `FSP_FSCTL_TRANSACT_BUF` at `at` of `request`
    /// names in the buffer of the request; a reference past the request
    /// answers `InvalidData`.
    fn units(request: &[u8], at: usize) -> Result<Vec<u16>> {
        let offset = BUFFER_AT + Self::u16_at(request, at)?.to_usize();
        let size = Self::u16_at(request, at + SIZE_AT)?.to_usize();
        let Some(bytes) = request.get(offset..offset + size) else {
            bail!(InvalidData, "a name past its request");
        };
        let units = bytes.as_chunks::<2>().0.iter();
        let units = units.map(|unit| u16::from_le_bytes(*unit));
        Ok(units.take_while(|unit| *unit != 0).collect())
    }

    /// The path of the open `context`; a context the volume holds no open of
    /// answers `NotFound`.
    fn path(&self, context: u64) -> Result<String> {
        let Some(open) = self.opens.get(&context) else {
            bail!(NotFound, "open {context}");
        };
        Ok(open.path.clone())
    }

    /// Moves the path of every open at `from` or below it under `to`.
    fn moved(&mut self, from: &str, to: &str) {
        let below = format!("{from}{SLASH}");
        for open in self.opens.values_mut() {
            if open.path == from || open.path.starts_with(&below) {
                open.path = format!("{to}{}", &open.path[from.len()..]);
            }
        }
    }

    /// Writes `field` into `bytes` at `at`.
    fn put(bytes: &mut [u8], at: usize, field: &[u8]) {
        bytes[at..at + field.len()].copy_from_slice(field);
    }

    /// The length of `bytes` bytes in a field of 32 bits: every answer of the
    /// drive stays within the request it answers.
    fn length(bytes: usize) -> u32 {
        u32::try_from(bytes).unwrap_or(u32::MAX)
    }

    /// The size of `bytes` bytes in a field of 16 bits: every entry and
    /// label of the drive stays within one request.
    fn short(bytes: usize) -> u16 {
        u16::try_from(bytes).unwrap_or(u16::MAX)
    }

    /// The 16-bit field of `request` at `at`; a shorter request answers
    /// `InvalidData`.
    fn u16_at(request: &[u8], at: usize) -> Result<u16> {
        let Some(field) = request.get(at..).and_then(<[u8]>::first_chunk)
        else {
            bail!(InvalidData, "request of {} bytes", request.len());
        };
        Ok(u16::from_le_bytes(*field))
    }

    /// The 32-bit field of `request` at `at`; a shorter request answers
    /// `InvalidData`.
    fn u32_at(request: &[u8], at: usize) -> Result<u32> {
        let Some(field) = request.get(at..).and_then(<[u8]>::first_chunk)
        else {
            bail!(InvalidData, "request of {} bytes", request.len());
        };
        Ok(u32::from_le_bytes(*field))
    }

    /// The 64-bit field of `request` at `at`; a shorter request answers
    /// `InvalidData`.
    fn u64_at(request: &[u8], at: usize) -> Result<u64> {
        let Some(field) = request.get(at..).and_then(<[u8]>::first_chunk)
        else {
            bail!(InvalidData, "request of {} bytes", request.len());
        };
        Ok(u64::from_le_bytes(*field))
    }
}

#[cfg(test)]
mod cases {
    use alloc::{format, string::String, vec, vec::Vec};

    use wasm_direct_core::{RuntimeBuilder, builtins, default::TryDefault};

    use crate::os::windows::{free_drive_letter, system_directory};

    use super::{
        WinFsp,
        consts::{
            ANSWER, ANSWER_SIZE, BUFFER_AT, CREATE, FILE_NAME_AT, IO_STATUS_AT,
            KIND_AT, NAME_AT, REQUESTS, SERIAL_AT, STATUS_AT, VOLUME,
        },
    };

    /// The status of an open of a name the volume holds none of
    /// (`STATUS_OBJECT_NAME_NOT_FOUND`).
    const NOT_FOUND: u32 = 0xC000_0034;

    /// The transacts the case waits through for the first request.
    const ROUNDS: usize = 8;

    /// The milliseconds the case waits for the program after the volume
    /// ends.
    const WAIT: u32 = 30_000;

    /// The parameters name their own size first and the serial and the
    /// name of the file system at their offsets, and a volume of the disk
    /// device opens with its name and closes.
    #[test]
    fn volume_of_the_disk_device() {
        let bytes = WinFsp::parameters(0x5044_4E44);
        assert_eq!(
            usize::from(u16::from_le_bytes([bytes[0], bytes[1]])),
            VOLUME
        );
        assert_eq!(
            bytes[SERIAL_AT..SERIAL_AT + 4],
            0x5044_4E44_u32.to_le_bytes()
        );
        assert_eq!(bytes[NAME_AT..NAME_AT + 4], [b'D', 0, b'a', 0]);

        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let volume = WinFsp::open(0x5044_4E44).await.unwrap();
            assert!(volume.name().starts_with(r"\Device\Volume{"));
            volume.close().await.unwrap();
        })
    }

    /// A program that opens the root of the drive reaches the volume as one
    /// create request of the root, which the first transact of the volume
    /// reads, and the answer of the next transact ends that open with
    /// `STATUS_OBJECT_NAME_NOT_FOUND`, so the program ends with its error.
    #[test]
    fn first_request_of_the_drive() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let letter = free_drive_letter().unwrap();
            let drive = format!("{letter}:");
            let root = format!(r"{drive}\");
            let system = system_directory().unwrap();
            let program = system.join("icacls.exe");
            let mut volume = WinFsp::open(0x5044_4E44).await.unwrap();
            if let Err(error) = volume.mount(&drive) {
                volume.close().await.unwrap();
                panic!("could not mount the available drive: {error}");
            }
            let child = builtins::process::spawn(
                &program,
                &[root.as_str()],
                &system,
                "",
                "",
            )
            .await;
            let id = match child {
                Ok(id) => id,
                Err(error) => {
                    volume.close().await.unwrap();
                    panic!("could not start icacls: {error}");
                }
            };
            let mut requests = vec![0; REQUESTS];
            let mut count = 0;
            for _ in 0..ROUNDS {
                count = volume.transact(&[], &mut requests).await.unwrap();
                if count > 0 {
                    break;
                }
            }
            let mut answer = [0; ANSWER];
            answer[2..4].copy_from_slice(&ANSWER_SIZE.to_le_bytes());
            answer[KIND_AT..IO_STATUS_AT]
                .copy_from_slice(&requests[KIND_AT..IO_STATUS_AT]);
            answer[STATUS_AT..STATUS_AT + 4]
                .copy_from_slice(&NOT_FOUND.to_le_bytes());
            let sent = volume.transact(&answer, &mut []).await;
            let ended = builtins::process::wait(id, WAIT).await;
            builtins::process::release(id).await.unwrap();
            volume.close().await.unwrap();
            assert_eq!(sent.unwrap(), 0);
            assert_ne!(ended.unwrap(), 0);
            assert!(count > BUFFER_AT);
            let field = |at: usize| {
                usize::from(u16::from_le_bytes([
                    requests[at],
                    requests[at + 1],
                ]))
            };
            let kind = requests[KIND_AT..KIND_AT + 4].try_into().unwrap();
            assert_eq!(u32::from_le_bytes(kind), CREATE);
            let offset = BUFFER_AT + field(FILE_NAME_AT);
            let name = &requests[offset..offset + field(FILE_NAME_AT + 2)];
            let units: Vec<u16> = name
                .as_chunks::<2>()
                .0
                .iter()
                .map(|unit| u16::from_le_bytes(*unit))
                .take_while(|unit| *unit != 0)
                .collect();
            assert_eq!(String::from_utf16(&units).unwrap(), r"\");
        })
    }
}
