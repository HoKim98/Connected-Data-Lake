//! The filesystem subsystem of the controller.

mod consts;
mod encoding;

use alloc::{boxed::Box, format, string::String, vec::Vec};
use core::{ops::Range, pin::pin, str, time};

use serde::{Deserialize, Serialize};
use wasm_direct_core::{
    builtins::{self, process},
    clap::{Arg, ArgAction, ArgMatches, Command},
    error::{ErrorKind, bail},
    fs::{DIR_MODE, File, FileOptions, FileType},
    futures::{StreamExt, TryStreamExt},
    path::PathBuf,
    result::Result,
    serde::BytesSerialize,
};
use wasm_direct_http::{HttpHandle, HttpResponse};

use crate::http::Http;

#[cfg(not(windows))]
use self::consts::WORKING;
use self::consts::{
    ARCHIVER, ARCHIVER_FOLDER, ARCHIVER_ROUNDS,
    ARCHIVER_WAIT, BLOCK, BUFFER, CHANGE, CLOSED, CONTENT_TYPE, DECOMPRESS,
    DECOMPRESSORS, DIRECTORY, DOTS, ENV, EXPORT, EXPORT_ARCHIVE, FILE,
    FILE_OLD, FOREIGN, HEX, ID, JSON, KIND, MAGIC, NAME, OCTAL, OPEN, PACK,
    PACKED, PACKED_RANDOM, PART, PART_BYTES, PERCENT, PREFIX, ROUTE,
    SEPARATOR, SIZE, SLASH, STATS, SYSTEM_ID, TAR, TEMPORARY,
    TEMPORARY_ENV, TEMPORARY_ID, USTAR,
};

/// The places of the system the archiver work takes, each under a directory
/// the system names: the optional system root and the head of the name of a
/// packed folder of an export.
#[derive(Clone, Copy)]
struct Places {
    system: Option<&'static str>,
    temporary: &'static str,
}

/// The query of a request: the directory it lists or the file it opens.
#[derive(Deserialize)]
struct Query {
    path: PathBuf,
}

/// The query of a part of a file: its path, the byte its part starts at and
/// the bytes of the part.
#[derive(Deserialize)]
struct Part {
    length: u64,
    offset: u64,
    path: PathBuf,
}

/// A change of `POST /v1/files/change`.
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Op {
    Delete,
    Extract,
    Mkdir,
    Move,
    Put,
    Write,
}

/// The query of a change: its kind, the path it takes, for a move the path
/// it gives, and for a put the byte its body starts at.
#[derive(Deserialize)]
struct Change {
    offset: Option<u64>,
    op: Op,
    path: PathBuf,
    to: Option<PathBuf>,
}

/// One entry of a directory: its name, whether it opens as a directory, and
/// the milliseconds of its last change since the Unix epoch and its bytes
/// where its `statx` answers.
#[derive(Serialize)]
struct Entry {
    directory: bool,
    modified: Option<u64>,
    name: String,
    size: Option<u64>,
}

// 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와 HTTP
// 프로토콜 상에서 통신하는 것을 원칙으로 한다." and "파일시스템 탭의 루트
// 디렉토리 화면도 일반 디렉토리처럼 구성해야 한다." and "즉, 각 task 는 VPN,
// 파일시스템 등 각각의 전문분야를 가지는 서브시스템이기도 하다." and "Clap CLI
// 명령인자(환경변수도 지원) 로 명시적으로 특정 서브시스템만 활성화하는 방식으로
// 각 에이전트가 절대 충돌할 일이 없도록 구현할 수 있다."
/// The filesystem subsystem of the controller: the local HTTP owner answers
/// the listing of a directory at `GET /v1/files?path=<directory>`, each
/// entry with its name and whether it opens as a directory, read through
/// one eDMA streaming work at each request, and the bytes of a file at
/// `GET /v1/files/content?path=<file>`, read in one eDMA work up to one
/// answer buffer and spliced from the file into the connection above it.
/// The root directory lists like every other one. The switch
/// `--filesystem` turns it on; it holds no task, timer or poll, so the
/// controller at rest spends zero CPU on it.
pub struct Filesystem;

impl Filesystem {
    /// Adds the switch `--filesystem` of the subsystem, also taken from its
    /// environment value `WASM_DIRECT_CONTROLLER_FILESYSTEM`, to the Clap
    /// command.
    pub fn switch(command: Command) -> Command {
        let switch = Arg::new(ID).long(ID).env(ENV).action(ArgAction::SetTrue);
        let system = Arg::new(SYSTEM_ID).long(SYSTEM_ID);
        let temporary = Arg::new(TEMPORARY_ID)
            .long(TEMPORARY_ID)
            .env(TEMPORARY_ENV);
        #[cfg(not(any(windows, target_os = "macos")))]
        let command = command.args(consts::EXPORT_DIRECTORIES.map(
            |(id, env)| Arg::new(id).long(id).env(env).hide(true),
        ));
        command.arg(switch).arg(system).arg(temporary)
    }

    /// The places of the system under the system directory and the
    /// temporary directory `switches` names, once for the process; a
    /// directory the system named none of answers `None`.
    fn places(switches: &ArgMatches) -> Option<Places> {
        let under = |folder: &str, tail: &str| -> &'static str {
            let folder = folder.trim_end_matches(SEPARATOR);
            format!("{folder}{SEPARATOR}{tail}").leak()
        };
        let system = switches
            .get_one::<String>(SYSTEM_ID)
            .filter(|path| !path.is_empty());
        let temporary = switches
            .get_one::<String>(TEMPORARY_ID)
            .map(String::as_str)
            .filter(|path| !path.is_empty());
        #[cfg(target_os = "macos")]
        let darwin_directory = temporary
            .is_none()
            .then(crate::os::macos::temporary_directory)
            .flatten();
        #[cfg(target_os = "macos")]
        let temporary = temporary.or(darwin_directory.as_deref());
        #[cfg(not(any(windows, target_os = "macos")))]
        let temporary = temporary.or_else(|| {
            let [(service, _), (runtime, _), (home, _)] =
                consts::EXPORT_DIRECTORIES;
            let service =
                switches.get_one::<String>(service).and_then(|paths| {
                    paths.split(':').find(|path| path.starts_with('/'))
                });
            [
                service,
                switches.get_one::<String>(runtime).map(String::as_str),
                switches.get_one::<String>(home).map(String::as_str),
            ]
            .into_iter()
            .flatten()
            .find(|path| path.starts_with('/'))
        });
        #[cfg(windows)]
        let windows_directory = temporary
            .is_none()
            .then(crate::os::windows::temporary_directory)
            .and_then(Result::ok);
        #[cfg(windows)]
        let temporary = temporary.or(windows_directory.as_deref());
        Some(Places {
            system: system.map(|path| -> &'static str { path.clone().leak() }),
            temporary: under(temporary?, TEMPORARY),
        })
    }

    // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각
    // 반응하고"
    /// Registers the listing at `GET /v1/files`, the bytes of a file at
    /// `GET /v1/files/content` and at `GET /v1/files/export/<name>`, the
    /// changes and the parts of the local HTTP owner when the switch stands
    /// in `switches`; each path of a request goes through `reach` first, the
    /// path that reaches it without crossing a drive of this controller.
    pub fn register<R>(http: &mut Http, switches: &ArgMatches, reach: R)
    where
        R: AsyncFn(PathBuf) -> Result<PathBuf> + Copy + 'static,
    {
        if switches.get_flag(ID) {
            let places = Self::places(switches);
            http.register(ROUTE, move || {
                Some(move |handle| Self::send(handle, reach))
            });
            http.register(OPEN, move || {
                Some(move |handle| Self::open(handle, reach))
            });
            http.register(CHANGE, move || {
                Some(move |handle| Self::changed(handle, reach, places))
            });
            http.register(PART, move || {
                Some(move |handle| Self::part(handle, reach))
            });
            http.register(EXPORT, move || {
                Some(move |handle| Self::export(handle, reach))
            });
            http.register(EXPORT_ARCHIVE, move || {
                Some(move |handle| Self::archive(handle, reach, places))
            })
        }
    }

    // 교시: "남은일같은소리하네복구다끝냈냐고" and "로컬이든 원격이든 리소스에
    // 대한 모든 접근은 로컬 컨트롤러를 통해야 한다."
    /// Answers `POST /v1/files/change?op=<op>&path=<path>` in JSON, one route
    /// for each change, so the reach of the peers carries it as the `POST`
    /// the HTTP client of wasm-direct-http sends: `mkdir` makes the folder of
    /// `path`, `move` moves `path` to `to`, `delete` removes `path`, `write`
    /// writes the body as the whole file of `path` with its parents and `put`
    /// writes the body into the file of `path` from the byte `offset`, so a
    /// viewer moves a large file in parts, each path through `reach`; a fault
    /// answers its status.
    async fn changed<R>(
        mut handle: HttpHandle,
        reach: R,
        places: Option<Places>,
    ) -> Result<HttpResponse>
    where
        R: AsyncFn(PathBuf) -> Result<PathBuf>,
    {
        let body = async {
            let Change {
                offset,
                op,
                path,
                to,
            } = handle.query()?;
            let path = reach(path).await?;
            match op {
                Op::Mkdir => {
                    builtins::fs::mkdir(&path, DIR_MODE, false).await?;
                    Self::own(&path).await;
                }
                Op::Move => {
                    let to = to.ok_or(ErrorKind::InvalidInput)?;
                    builtins::fs::rename(&path, &reach(to).await?).await?;
                }
                Op::Delete => Self::remove(path).await?,
                Op::Extract => {
                    let to = reach(to.ok_or(ErrorKind::InvalidInput)?).await?;
                    let places = places.ok_or(ErrorKind::NotFound)?;
                    Self::extract(path, &to, places.system).await?;
                    Self::own(&to).await;
                }
                Op::Put => {
                    let offset = offset.ok_or(ErrorKind::InvalidInput)?;
                    let offset = i64::try_from(offset)
                        .map_err(|_| ErrorKind::InvalidInput)?;
                    let body = handle.body().await?;
                    let options = FileOptions::default().create().write_only();
                    let file = File::open(&path, options).await?;
                    let written = file.write_to(offset, body).await;
                    file.close().await?;
                    written?;
                }
                Op::Write => {
                    let body = handle.body().await?;
                    let options =
                        FileOptions::default().create().truncate().write_only();
                    let file = match File::open(&path, options).await {
                        Err(error) if *error.kind() == ErrorKind::NotFound => {
                            let Some(parent) = path.parent().filter(|parent| !parent.is_empty()) else {
                                return Err(error);
                            };
                            let parent = PathBuf::try_from(parent)?;
                            builtins::fs::mkdir(&parent, DIR_MODE, true).await?;
                            File::open(
                                &path,
                                FileOptions::default().create().truncate().write_only(),
                            )
                            .await?
                        }
                        result => result?,
                    };
                    let written = file.write_all(body).await;
                    file.close().await?;
                    written?;
                    Self::own(&path).await;
                }
            }
            ().to_json_bytes().await
        };
        let body = match body.await {
            Ok(body) => body,
            Err(error) => return Http::fault(handle, error).await,
        };
        let mut response = Http::ok(handle).await?;
        response.append_header(CONTENT_TYPE, JSON);
        response.body(body).await
    }

    // 교시: "또한, 파일시스템에서 마운트가능한 디렉토리 및 장치는 우측 탭에
    // '열기' 뿐만 아니라 '마운트' 버튼도 추가한다." and "내가 보는 화면에선
    // 모든 기능이 정상 작동하고, 모두 즉각 반응하고"
    /// Answers the request `handle` with the bytes of the file of its query
    /// and their length, or with the status of the error of its open. A file
    /// of up to one answer buffer reads in one eDMA work and leaves through
    /// the buffered answer of wasm-direct-http, beside its head in one send;
    /// a larger file splices from the file into the connection.
    async fn open<R>(handle: HttpHandle, reach: R) -> Result<HttpResponse>
    where
        R: AsyncFn(PathBuf) -> Result<PathBuf>,
    {
        let file = Self::file(&handle, reach).await;
        Self::answer(handle, file).await
    }

    // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각
    // 반응하고"
    /// Answers `GET /v1/files/export/<name>?path=<folder>` as `open` answers
    /// the file `name` of the folder `folder`, the address of each file of a
    /// listing that a viewer drags out of the page as a download, the
    /// export of the original controller; a name with a separator or a drive,
    /// or one of `DOTS`, answers `InvalidInput`.
    async fn export<R>(handle: HttpHandle, reach: R) -> Result<HttpResponse>
    where
        R: AsyncFn(PathBuf) -> Result<PathBuf>,
    {
        let file = async {
            let (folder, name) = Self::exported(&handle)?;
            let path = PathBuf::try_from(alloc::format!("{folder}{name}"))?;
            let path = reach(path).await?;
            let file = File::open(&path, FileOptions::default().read_only());
            let file = file.await?;
            if matches!(file.metadata.ty(), FileType::File) {
                return Ok(file);
            }
            file.close().await?;
            bail!(InvalidInput, "file {path:?}")
        };
        let file = file.await;
        Self::answer(handle, file).await
    }

    // 교시: "파일시스템의 경우 파일 관리, 디렉토리 업로드, 압축 등이 가능해야
    // 하며"
    /// Answers `GET /v1/files/export/archive/<name>?path=<folder>` with the
    /// folder `name` of `folder` as TAR under gzip, the archive of the export
    /// of the original controller, which the archiver of the system packs
    /// (`tar -c -z -f <file> -C <folder> <name>`) into a file of
    /// `TEMPORARY` that leaves once the answer ends; an archiver that fails
    /// answers `InvalidData`.
    async fn archive<R>(
        handle: HttpHandle,
        reach: R,
        places: Option<Places>,
    ) -> Result<HttpResponse>
    where
        R: AsyncFn(PathBuf) -> Result<PathBuf>,
    {
        let Some(Places {
            system,
            temporary,
        }) = places
        else {
            return Http::fault(handle, ErrorKind::NotFound.into()).await;
        };
        let mut random = [u8::MIN; PACKED_RANDOM];
        if let Err(error) = builtins::clock::fill_random(&mut random).await {
            return Http::fault(handle, error).await;
        }
        let random = u64::from_ne_bytes(random);
        let packed = format!("{temporary}{random:016x}{PACKED}");
        let packed = match PathBuf::try_from(packed) {
            Ok(packed) => packed,
            Err(error) => return Http::fault(handle, error).await,
        };
        let file = async {
            let archiver = Self::archiver(system).await?;
            let (folder, name) = Self::exported(&handle)?;
            let folder = reach(PathBuf::try_from(folder)?).await?;
            let [create, gzip, file] = PACK;
            let (archive, folder): (&str, &str) = (&packed, &folder);
            let arguments = [
                create,
                gzip,
                file,
                archive,
                ARCHIVER_FOLDER,
                folder,
                name.as_str(),
            ];
            Self::run(&archiver, &arguments, CLOSED).await?;
            File::open(&packed, FileOptions::default().read_only()).await
        };
        let file = file.await;
        let answered = Self::answer(handle, file).await;
        let _ = builtins::fs::unlink(&packed).await;
        answered
    }

    /// The folder of the query of `handle` with its separator at its end and
    /// the name of the last segment of its path, percent-decoded; a name
    /// with a separator or a drive, or one of `DOTS`, answers
    /// `InvalidInput`.
    fn exported(handle: &HttpHandle) -> Result<(String, String)> {
        let Query { path } = handle.query()?;
        let name = handle.path().rsplit(SLASH).next().unwrap_or_default();
        let name = Self::unescape(name)?;
        let foreign = name.contains(SLASH) || name.contains(FOREIGN);
        if foreign || name.is_empty() || DOTS.contains(&name.as_str()) {
            bail!(InvalidInput, "an exported name of {name:?}");
        }
        let folder: &str = &path;
        let separator = match folder.contains(FOREIGN[0]) {
            true => FOREIGN[0],
            false => SLASH,
        };
        let folder = folder.trim_end_matches(separator);
        Ok((alloc::format!("{folder}{separator}"), name))
    }

    /// The text of the percent-encoded `text` (RFC 3986 clause 2.1), its
    /// bytes UTF-8; a broken escape or bytes outside UTF-8 answer
    /// `InvalidInput`.
    fn unescape(text: &str) -> Result<String> {
        let mut bytes = Vec::with_capacity(text.len());
        let mut rest = text.as_bytes();
        while let Some((&byte, tail)) = rest.split_first() {
            if byte != PERCENT {
                bytes.push(byte);
                rest = tail;
                continue;
            }
            let digits = tail.get(..2).and_then(|hex| str::from_utf8(hex).ok());
            let digits =
                digits.and_then(|hex| u8::from_str_radix(hex, HEX).ok());
            bytes.push(digits.ok_or(ErrorKind::InvalidInput)?);
            rest = tail.get(2..).unwrap_or_default();
        }
        String::from_utf8(bytes).map_err(|_| ErrorKind::InvalidInput.into())
    }

    /// Answers the request `handle` with the bytes of `file` and their
    /// length, or with the status of the error of its open, as `open` tells.
    async fn answer(
        handle: HttpHandle,
        file: Result<File>,
    ) -> Result<HttpResponse> {
        let file = match file {
            Ok(file) => file,
            Err(error) => return Http::fault(handle, error).await,
        };
        if file.metadata.size > BUFFER {
            let mut response = Http::ok(handle).await?;
            response.set_content_length(file.metadata.size);
            return response.copy_from_file(file).await;
        }
        let bytes = file.read().await;
        file.close().await?;
        match bytes {
            Ok(bytes) => Http::ok(handle).await?.body(bytes).await,
            Err(error) => Http::fault(handle, error).await,
        }
    }

    // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
    /// Answers `GET /v1/files/part?path=<file>&offset=<byte>&length=<bytes>`
    /// with the bytes of the file of the query, through `reach`, from
    /// `offset`, `length` of them and `PART` at most, fewer at its end, read
    /// through the eDMA reads of `read_at`, so a viewer moves a large file in
    /// parts; a fault answers its status.
    async fn part<R>(handle: HttpHandle, reach: R) -> Result<HttpResponse>
    where
        R: AsyncFn(PathBuf) -> Result<PathBuf>,
    {
        let bytes = async {
            let Part {
                length,
                offset,
                path,
            } = handle.query()?;
            let path = reach(path).await?;
            let options = FileOptions::default().read_only();
            let file = File::open(&path, options).await?;
            let read = Self::read_at(&file, offset, length.min(PART_BYTES));
            let read = read.await;
            file.close().await?;
            read
        };
        match bytes.await {
            Ok(bytes) => Http::ok(handle).await?.body(bytes).await,
            Err(error) => Http::fault(handle, error).await,
        }
    }

    /// Opens the regular file of the query of `handle`, through `reach`, to
    /// read, with its metadata, in one eDMA work; any other kind of the whole
    /// `S_IFMT` field closes and answers `InvalidInput`.
    async fn file<R>(handle: &HttpHandle, reach: R) -> Result<File>
    where
        R: AsyncFn(PathBuf) -> Result<PathBuf>,
    {
        let Query { path } = handle.query()?;
        let path = reach(path).await?;
        let file =
            File::open(&path, FileOptions::default().read_only()).await?;
        if matches!(file.metadata.ty(), FileType::File) {
            return Ok(file);
        }
        file.close().await?;
        bail!(InvalidInput, "file {path:?}")
    }

    /// Answers the request `handle` with the listing of the directory of its
    /// query in JSON, or with the status of the error of its read.
    async fn send<R>(handle: HttpHandle, reach: R) -> Result<HttpResponse>
    where
        R: AsyncFn(PathBuf) -> Result<PathBuf>,
    {
        let body = match Self::list(&handle, reach).await {
            Ok(body) => body,
            Err(error) => return Http::fault(handle, error).await,
        };
        let deflated = encoding::deflate(&handle, &body);
        let mut response = Http::ok(handle).await?;
        response.append_header(CONTENT_TYPE, JSON);
        response.append_header("vary", "accept-encoding");
        if let Some(deflated) = deflated {
            response.append_header("content-encoding", "deflate");
            response.body(deflated).await
        } else {
            response.body(body).await
        }
    }

    // 교시: "파일시스템의 경우 파일 관리, 디렉토리 업로드, 압축 등이 가능해야
    // 하며"
    /// Extracts the archive `path` into the new directory `to`: a plain TAR
    /// archive through `untar`, and every other one, such as TAR under bzip2
    /// or xz and 7z, through the archiver of the system in the form the
    /// original controller took for them (`tar -x -f <archive>
    /// -C <folder>`), and a single compressed file, such as one under bzip2
    /// or xz outside TAR, through the decompressor of its tail of
    /// `DECOMPRESSORS` into the file of its name without that tail, each
    /// started by the process work of wasm-direct-core; an archiver or a
    /// decompressor that fails answers `InvalidData`.
    async fn extract(
        path: PathBuf,
        to: &PathBuf,
        system: Option<&str>,
    ) -> Result<()> {
        let (archive, folder): (&str, &str) = (&path, to);
        let lower = archive.to_ascii_lowercase();
        if lower.ends_with(TAR) {
            return Self::untar(path, to).await;
        }
        builtins::fs::mkdir(to, DIR_MODE, false).await?;
        let single = DECOMPRESSORS.iter().find_map(|(tail, program)| {
            let stem = lower.strip_suffix(tail)?;
            let name = path.file_name()?;
            let name = name.get(..name.len().checked_sub(tail.len())?)?;
            (!stem.ends_with(TAR)).then(|| (*program, to.join(name)))
        });
        let [extract, file] = ARCHIVER;
        let arguments = [extract, file, archive, ARCHIVER_FOLDER, folder];
        let [decompress, output] = DECOMPRESS;
        let decompressing = [decompress, output, archive];
        match &single {
            Some((program, single)) => {
                let program = cfg_select! {
                    any(target_os = "linux", target_os = "macos") => {
                        crate::os::system_program(program).await?
                    }
                    _ => PathBuf::try_from(*program)?,
                };
                Self::run(&program, &decompressing, single).await
            }
            None => {
                let archiver = Self::archiver(system).await?;
                Self::run(&archiver, &arguments, CLOSED).await
            }
        }
    }

    async fn archiver(system: Option<&str>) -> Result<PathBuf> {
        cfg_select! {
            windows => {
                use crate::os::windows;
                let path = match system {
                    Some(root) => windows::system_program_in("tar.exe", root)?,
                    None => windows::system_program("tar.exe")?,
                };
                PathBuf::try_from(path)
            }
            any(target_os = "linux", target_os = "macos") => {
                crate::os::system_program_in("tar", system).await
            }
            _ => {
                let _ = system;
                Err(ErrorKind::NotFound.into())
            }
        }
    }

    /// Runs `program` with `arguments`, its standard output into the file
    /// `output` (closed when empty), through the process work of
    /// wasm-direct-core, and waits for it through `ARCHIVER_ROUNDS` waits of
    /// `ARCHIVER_WAIT` at most; an exit other than zero answers
    /// `InvalidData`.
    async fn run(
        program: &str,
        arguments: &[&str],
        output: &str,
    ) -> Result<()> {
        #[cfg(windows)]
        let directory = crate::os::windows::system_windows_directory()?;
        #[cfg(windows)]
        let directory = directory.as_str();
        #[cfg(not(windows))]
        let directory = WORKING;
        let started =
            process::spawn(program, arguments, directory, output, CLOSED);
        let id = started.await?;
        let mut waited = process::wait(id, ARCHIVER_WAIT).await;
        for _ in 1..ARCHIVER_ROUNDS {
            match &waited {
                Err(error) if *error.kind() == ErrorKind::TimedOut => {
                    waited = process::wait(id, ARCHIVER_WAIT).await;
                }
                _ => break,
            }
        }
        let _ = process::terminate(id).await;
        process::release(id).await?;
        match waited? {
            0 => Ok(()),
            _ => Err(ErrorKind::InvalidData.into()),
        }
    }

    /// Extracts the TAR archive `path`, the ustar form of POSIX
    /// (IEEE Std 1003.1, pax), into the new directory `to`: each regular file
    /// and each directory of a header whose name stays inside `to`; a link,
    /// a device or any other kind leaves, and a name that climbs out of `to`
    /// or names a drive answers `InvalidData`.
    async fn untar(path: PathBuf, to: &PathBuf) -> Result<()> {
        let options = FileOptions::default().read_only();
        let archive = File::open(&path, options).await?;
        let extracted = async {
            builtins::fs::mkdir(to, DIR_MODE, false).await?;
            let size = archive.metadata.size;
            let mut at = 0_u64;
            let mut header = Vec::new();
            while at.saturating_add(BLOCK) <= size {
                header.clear();
                Self::read_at_into(&archive, at, BLOCK, &mut header).await?;
                if header.iter().all(|byte| *byte == 0) {
                    break;
                }
                let text = |range: Range<usize>| {
                    let field = header.get(range).unwrap_or_default();
                    let field = field.split(|byte| *byte == 0).next();
                    str::from_utf8(field.unwrap_or_default())
                        .map_err(|_| ErrorKind::InvalidData)
                };
                let name = text(NAME)?;
                let prefix = match header.get(MAGIC) == USTAR {
                    true => text(PREFIX)?,
                    false => "",
                };
                let digits = text(SIZE)?.trim_matches(|one| one == ' ');
                let length = u64::from_str_radix(digits, OCTAL)
                    .map_err(|_| ErrorKind::InvalidData)?;
                let mut target = to.clone();
                for part in prefix.split(SLASH).chain(name.split(SLASH)) {
                    match part {
                        "" | "." => {}
                        ".." => return Err(ErrorKind::InvalidData.into()),
                        part if part.contains(FOREIGN) => {
                            return Err(ErrorKind::InvalidData.into());
                        }
                        part => target = target.join(part),
                    }
                }
                match header.get(KIND).copied().unwrap_or_default() {
                    FILE | FILE_OLD => {
                        let data =
                            Self::read_at(&archive, at + BLOCK, length).await?;
                        let file = File::create(&target, true).await?;
                        let written = file.write_all(data).await;
                        file.close().await?;
                        written?;
                    }
                    DIRECTORY => {
                        builtins::fs::mkdir(&target, DIR_MODE, true).await?
                    }
                    _ => {}
                }
                at += BLOCK + length.div_ceil(BLOCK) * BLOCK;
            }
            Ok(())
        };
        let extracted = extracted.await;
        archive.close().await?;
        extracted
    }

    /// Reads `count` bytes of `file` from `offset` into a buffer of its own
    /// through eDMA reads, fewer at its end.
    async fn read_at(file: &File, offset: u64, count: u64) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        Self::read_at_into(file, offset, count, &mut bytes).await?;
        Ok(bytes)
    }

    /// Fills an empty buffer, which may already have capacity from a read.
    async fn read_at_into(
        file: &File,
        offset: u64,
        count: u64,
        bytes: &mut Vec<u8>,
    ) -> Result<()> {
        while (bytes.len() as u64) < count {
            let read = bytes.len() as u64;
            let at = (offset + read) as i64;
            if file.read_buf(bytes, at, count - read).await? == 0 {
                break;
            }
        }
        Ok(())
    }

    /// Removes `path` with zero link followed: an unlink first, which takes
    /// a file or a link whole; then the removal of an empty directory, which
    /// takes a junction whole; a directory that holds entries takes each of
    /// them by the same steps, then itself.
    async fn remove(path: PathBuf) -> Result<()> {
        if builtins::fs::unlink(&path).await.is_ok() {
            return Ok(());
        }
        let Err(error) = builtins::fs::rmdir(&path).await else {
            return Ok(());
        };
        let entries = builtins::fs_stream::listdir(&path).await?;
        let entries: Vec<_> = entries.try_collect().await?;
        let mut removed = false;
        for entry in &entries {
            let name = entry.name().unwrap_or_default().to_string_lossy();
            if DOTS.contains(&&*name) {
                continue;
            }
            Box::pin(Self::remove(path.join(&name))).await?;
            removed = true;
        }
        if !removed {
            return Err(error);
        }
        builtins::fs::rmdir(&path).await
    }

    // 교시: "남은일같은소리하네복구다끝냈냐고"
    /// Lists in JSON the entries of the directory of the query of `handle`,
    /// through `reach`, without its own two dots, each with the time of its
    /// last change and its size from the `statx` work of wasm-direct-core,
    /// which follows a final link; an entry of a kind other than a directory
    /// or a file, such as a link, opens as a directory when its target,
    /// through `reach`, reads as one by the kind of the whole `S_IFMT` field,
    /// so a socket or a device lists as a file.
    async fn list<R>(handle: &HttpHandle, reach: R) -> Result<Vec<u8>>
    where
        R: AsyncFn(PathBuf) -> Result<PathBuf>,
    {
        let Query { path } = handle.query()?;
        let path = reach(path).await?;
        let entries = builtins::fs_stream::listdir(&path).await?;
        // Refill each completed metadata slot immediately. Number the rows
        // ahead of the reads so slow entries keep their directory position.
        let (path, reach) = (&path, &reach);
        let rows = entries.try_filter_map(|entry| async move {
            let name = entry.name().unwrap_or_default().to_string_lossy();
            Ok((!DOTS.contains(&&*name))
                .then(|| (entry.ty(), name.into_owned())))
        });
        let rows = rows.enumerate().map(|(index, row)| {
            row.map(|(kind, name)| async move {
                let joined = path.join(&name);
                let metadata = builtins::fs::statx(&joined).await.ok();
                let directory = match kind {
                    FileType::Directory => true,
                    FileType::File => false,
                    _ => match reach(joined.clone()).await {
                        // On Unix, statx already follows the final link. On
                        // Windows, kind opens the reparse target separately.
                        Ok(target) if cfg!(unix) && target == joined => {
                            metadata.as_ref().is_some_and(|value| {
                                matches!(value.ty(), FileType::Directory)
                            })
                        }
                        Ok(target) => {
                            Self::kind(&target).await.is_ok_and(|kind| {
                                matches!(kind, FileType::Directory)
                            })
                        }
                        Err(_) => false,
                    },
                };
                let modified = metadata.and_then(|metadata| {
                    let mtime = time::Duration::from(metadata.mtime);
                    mtime.as_millis().try_into().ok()
                });
                let size = metadata.map(|metadata| metadata.size);
                Ok((
                    index,
                    Entry {
                        directory,
                        modified,
                        name,
                        size,
                    },
                ))
            })
        });
        let mut rows = pin!(rows.try_buffer_unordered(STATS));
        let mut ordered = Vec::new();
        while let Some((index, entry)) = rows.try_next().await? {
            if ordered.len() <= index {
                ordered.resize_with(index + 1, || None);
            }
            ordered[index] = Some(entry);
        }
        let listing: Vec<_> = ordered.into_iter().flatten().collect();
        listing.to_json_bytes().await
    }
}

// 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고"
// and "파일시스템 탭의 루트 디렉토리 화면도 일반 디렉토리처럼 구성해야 한다."
cfg_select! {
    windows => {
        impl Filesystem {
            /// The kind of the target of `path` through the open of
            /// wasm-direct-core, which follows a reparse point, since its
            /// `statx` work opens a reparse point itself; a target whose open
            /// meets a denial, such as a junction that denies its listing,
            /// takes the kind of the reparse point itself.
            async fn kind(path: &PathBuf) -> Result<FileType> {
                let options = FileOptions::default().read_only();
                let Ok(file) = File::open(path, options).await else {
                    return Ok(builtins::fs::statx(path).await?.ty());
                };
                let kind = file.metadata.ty();
                file.close().await?;
                Ok(kind)
            }
        }
    }
    _ => {
        impl Filesystem {
            /// The kind of the target of `path` through the `statx` work of
            /// wasm-direct-core, which follows a final link.
            async fn kind(path: &PathBuf) -> Result<FileType> {
                Ok(builtins::fs::statx(path).await?.ty())
            }
        }
    }
}

cfg_select! {
    any(target_os = "linux", target_os = "macos") => {
        cfg_select! {
            target_os = "linux" => {
                use self::consts::{
                    OWNER_PROGRAM, OWNER_RECURSIVE, OWNER_REFERENCE,
                };
            }
            _ => {
                use self::consts::{
                    OWNER_NAME, OWNER_PROGRAM, OWNER_SCRIPT, OWNER_SHELL,
                };
            }
        }

        impl Filesystem {
            // 교시: "파일시스템의 경우 파일 관리, 디렉토리 업로드, 압축 등이
            // 가능해야 하며"
            /// Hands `path` and everything under it to the owner and the
            /// group of its parent folder (`chown -R --reference=<parent>`
            /// of coreutils on Linux, the shell with stat and chown -R of
            /// BSD on macOS), started and waited through the process work of
            /// wasm-direct-core, as the controller runs as root there and the
            /// user of that folder reads and changes what the console makes
            /// in it; wasm-direct-core offers no chown. A failure leaves one
            /// warning and the change as it stands.
            async fn own(path: &PathBuf) {
                let Some(parent) = path.parent() else {
                    return;
                };
                let target: &str = path;
                let owned = async {
                    let program =
                        crate::os::system_program(OWNER_PROGRAM).await?;
                    #[cfg(target_os = "linux")]
                    let reference = format!("{OWNER_REFERENCE}{parent}");
                    #[cfg(target_os = "linux")]
                    let arguments = [OWNER_RECURSIVE, &reference, target];
                    #[cfg(target_os = "macos")]
                    let chown = crate::os::system_program("chown").await?;
                    #[cfg(target_os = "macos")]
                    let stat = crate::os::system_program("stat").await?;
                    #[cfg(target_os = "macos")]
                    let arguments = [
                        OWNER_SHELL,
                        OWNER_SCRIPT,
                        OWNER_NAME,
                        parent,
                        target,
                        &chown,
                        &stat,
                    ];
                    let started = process::spawn(
                        &program, &arguments, WORKING, CLOSED, CLOSED,
                    );
                    let id = started.await?;
                    let waited = process::wait(id, ARCHIVER_WAIT).await;
                    let _ = process::terminate(id).await;
                    process::release(id).await?;
                    match waited? {
                        0 => Ok(()),
                        _ => Err(ErrorKind::PermissionDenied.into()),
                    }
                };
                let owned: Result<()> = owned.await;
                if let Err(error) = owned {
                    ::wasm_direct_core::tracing::warn!(
                        "failed to hand {target} to the owner of {parent}: {error}"
                    );
                }
            }
        }
    }
    _ => {
        impl Filesystem {
            /// Leaves `path` as it stands: the controller runs as the user of
            /// the desktop, who owns what it makes.
            async fn own(_: &PathBuf) {}
        }
    }
}

#[cfg(test)]
mod cases {
    use alloc::{format, string::String, vec, vec::Vec};
    use core::net::SocketAddr;

    use serde::Deserialize;
    use wasm_direct_core::{
        RuntimeBuilder, builtins,
        clap::Command,
        default::TryDefault,
        fd::AsRawFd,
        fs::{DIR_MODE, File},
        futures::future::join,
        path::PathBuf,
        result::Result,
        serde::BytesDeserialize,
    };
    use wasm_direct_http::{
        HeaderMap, HttpClient, HttpRoutePattern, HttpServer, StaticHttpRouter,
    };

    use super::{
        Filesystem,
        consts::{BUFFER, CHANGE, ID, OPEN, ROUTE},
    };

    #[cfg(target_os = "linux")]
    #[test]
    fn export_directory_prefers_an_override_then_the_service_and_account() {
        use super::consts::{EXPORT_DIRECTORIES, TEMPORARY, TEMPORARY_ID};

        let command = Filesystem::switch(Command::new("controller"))
            .mut_arg(TEMPORARY_ID, |arg| arg.env(None::<&str>));
        let command = EXPORT_DIRECTORIES.into_iter().fold(command, |command, (id, _)| {
            command.mut_arg(id, |arg| arg.env(None::<&str>))
        });
        let settings = [
            "--filesystem-temporary", "/override",
            "--filesystem-service-runtime", "relative:/service:/other",
            "--filesystem-account-runtime", "/runtime",
            "--filesystem-account-home", "/account:name",
        ];
        for (settings, expected) in [
            (&settings[..], "/override"),
            (&settings[2..], "/service"),
            (
                &[
                    "--filesystem-temporary",
                    "",
                    "--filesystem-account-runtime",
                    "/runtime",
                ][..],
                "/runtime",
            ),
            (&settings[4..], "/runtime"),
            (&settings[6..], "/account:name"),
        ] {
            let switches = command.clone()
                .try_get_matches_from(core::iter::once("controller").chain(settings.iter().copied()))
                .unwrap();
            let places = Filesystem::places(&switches).unwrap();
            assert_eq!(places.temporary, format!("{expected}/{TEMPORARY}"));
        }
    }

    #[cfg(windows)]
    #[test]
    fn archiver_uses_the_system_directory_without_an_override() {
        use super::consts::TEMPORARY_ID;

        let command = Filesystem::switch(Command::new("controller"))
            .mut_arg(TEMPORARY_ID, |arg| arg.env(None::<&str>));
        let switches = command
            .clone()
            .try_get_matches_from(["controller"])
            .unwrap();
        assert!(Filesystem::places(&switches).unwrap().system.is_none());
        let runtime = RuntimeBuilder::try_default()
            .unwrap()
            .build_local()
            .unwrap();
        let expected = crate::os::windows::system_program("tar.exe").unwrap();
        let root = crate::os::windows::system_windows_directory().unwrap();
        let switches = command
            .try_get_matches_from(["controller", "--filesystem-system", &root])
            .unwrap();
        let system = Filesystem::places(&switches).unwrap().system;
        assert_eq!(system, Some(root.as_str()));
        runtime.block_on(async {
            let expected = PathBuf::try_from(expected).unwrap();
            assert_eq!(Filesystem::archiver(None).await.unwrap(), expected);
            assert_eq!(Filesystem::archiver(system).await.unwrap(), expected);
        });
    }

    /// One entry of a listing as the dashboard reads it.
    #[derive(Debug, Deserialize, PartialEq)]
    struct Row {
        directory: bool,
        name: String,
    }

    /// The status, the media type and the body of each answer.
    type Answers = Vec<(u16, String, Vec<u8>)>;

    /// The reach of the case: a path under `.filesystem-drive` goes on under
    /// `.filesystem-case`, the way a path inside a drive goes on at the root
    /// of its volume, and every other path answers as it stands.
    async fn reach(path: PathBuf) -> Result<PathBuf> {
        match path.strip_prefix(".filesystem-drive") {
            Some(rest) => PathBuf::try_from(format!(".filesystem-case{rest}")),
            None => Ok(path),
        }
    }

    /// Requests each of `paths`, one connection each, to `address`.
    async fn fetch(address: SocketAddr, paths: &[&str]) -> Result<Answers> {
        let mut answers = Vec::new();
        for path in paths {
            let mut client = HttpClient::connect(address).await?;
            let request = client.get(path).send().await?;
            let response = request.response().await?;
            let kind = response.headers().get_str("content-type");
            let kind = String::from(kind.unwrap_or(""));
            answers.push((response.status(), kind, response.body().await?));
            client.close().await?;
        }
        Ok(answers)
    }

    #[test]
    fn whole_file_write_replaces_the_previous_contents() {
        let runtime = RuntimeBuilder::try_default()
            .unwrap()
            .build_local()
            .unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], 17_325));
        let directory = ".filesystem-replace-case";
        let path = ".filesystem-replace-case%2Fa";
        runtime.block_on(async {
            let router = StaticHttpRouter::<&str>::default();
            let mut server = HttpServer::bind_with_router(address, 8, router)
                .await
                .unwrap();
            let change = HttpRoutePattern::from_static(CHANGE);
            server.register(CHANGE, change, || {
                Some(|handle| Filesystem::changed(handle, reach, None))
            });
            let open = HttpRoutePattern::from_static(OPEN);
            server.register(OPEN, open, || {
                Some(|handle| Filesystem::open(handle, reach))
            });
            let cases = [
                ("write", b"old contents".as_slice(), b"old contents".as_slice()),
                ("put&offset=0", b"new", b"new contents"),
                ("write", b"short", b"short"),
                ("write", b"", b""),
            ];
            let serve = async {
                for _ in 0..2 * cases.len() {
                    let fd = server.accept().await?.unwrap();
                    server.handle_raw_once(fd.as_raw_fd()).await;
                    fd.close().await?;
                }
                server.close().await
            };
            let check = async {
                let mut actual = Vec::new();
                let content = format!("/v1/files/content?path={path}");
                for (op, body, _) in cases {
                    let change = format!("/v1/files/change?op={op}&path={path}");
                    let mut client = HttpClient::connect(address).await?;
                    let request = client.post(&change).body(body.to_vec()).await?;
                    let response = request.response().await?;
                    let status = response.status();
                    response.body().await?;
                    client.close().await?;
                    let answer = fetch(address, &[&content]).await?.remove(0);
                    actual.push((status, answer.0, answer.2));
                }
                Result::Ok(actual)
            };
            let (served, actual) = join(serve, check).await;
            let directory = PathBuf::try_from(directory).unwrap();
            builtins::fs::unlink(&directory.join("a")).await.unwrap();
            builtins::fs::rmdir(&directory).await.unwrap();
            served.unwrap();
            for ((changed, opened, body), (_, _, expected)) in
                actual.unwrap().into_iter().zip(cases)
            {
                assert_eq!((changed, opened, body.as_slice()), (200, 200, expected));
            }
        });
    }

    /// The switch stands only when given; the listing answers a directory
    /// in JSON with each entry named once beside its kind and without the
    /// two dots, a socket listed as a file by its whole kind where the eDMA
    /// kind binds one at a path, and answers an absent directory with 404, a
    /// file in place of a directory with 400 (500 on Windows) and a query
    /// without its directory with 400; a file of one answer buffer opens with
    /// its bytes and their length in one send, a larger file opens spliced
    /// with every byte, and a directory asked as a file answers 400; the case
    /// serves each connection to the end in place, so it ends with every work
    /// of the connections done.
    #[test]
    fn listing_and_content() {
        let command = || Filesystem::switch(Command::new(ID));
        let off = command().try_get_matches_from([ID]).unwrap();
        assert!(!off.get_flag(ID));
        let on = command().try_get_matches_from([ID, "--filesystem"]);
        assert!(on.unwrap().get_flag(ID));

        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], 17_323));
        let directory = PathBuf::try_from(".filesystem-case").unwrap();
        runtime.block_on(async {
            builtins::fs::mkdir(&directory, DIR_MODE, true)
                .await
                .unwrap();
            let file = directory.join("a");
            let created = File::create(&file, false).await.unwrap();
            created.write_all(b"pond".to_vec()).await.unwrap();
            created.close().await.unwrap();
            let folder = directory.join("b");
            builtins::fs::mkdir(&folder, DIR_MODE, true).await.unwrap();
            let large = directory.join("c");
            let created = File::create(&large, false).await.unwrap();
            let bytes = vec![0; usize::try_from(BUFFER + 1).unwrap()];
            created.write_all(bytes).await.unwrap();
            created.close().await.unwrap();
            // The eDMA kinds of unix bind a socket at a path; its descriptor
            // closes at once and its file stays.
            let socket: Option<PathBuf> = cfg_select! {
                unix => Some(directory.join("d")),
                _ => None,
            };
            if let Some(socket) = &socket {
                let bound = builtins::socket::bind_unix(socket).await;
                bound.unwrap().close().await.unwrap();
            }
            let paths = [
                "/v1/files?path=.filesystem-drive",
                "/v1/files?path=.filesystem-case%2Fabsent",
                "/v1/files?path=.filesystem-case%2Fa",
                "/v1/files",
                "/v1/files/content?path=.filesystem-drive%2Fa",
                "/v1/files/content?path=.filesystem-case%2Fb",
                "/v1/files/content?path=.filesystem-case%2Fc",
            ];
            let router = StaticHttpRouter::<&str>::default();
            let mut server = HttpServer::bind_with_router(address, 8, router)
                .await
                .unwrap();
            let route = HttpRoutePattern::from_static(ROUTE);
            server.register(ROUTE, route, || {
                Some(|handle| Filesystem::send(handle, reach))
            });
            let open = HttpRoutePattern::from_static(OPEN);
            server.register(OPEN, open, || {
                Some(|handle| Filesystem::open(handle, reach))
            });
            let server = async move {
                for _ in paths {
                    let fd = server.accept().await?.unwrap();
                    server.handle_raw_once(fd.as_raw_fd()).await;
                    fd.close().await?;
                }
                server.close().await
            };
            let (server, answers) = join(server, fetch(address, &paths)).await;
            builtins::fs::unlink(&file).await.unwrap();
            builtins::fs::unlink(&large).await.unwrap();
            if let Some(socket) = &socket {
                builtins::fs::unlink(socket).await.unwrap();
            }
            builtins::fs::rmdir(&folder).await.unwrap();
            builtins::fs::rmdir(&directory).await.unwrap();
            server.unwrap();
            let answers = answers.unwrap();
            let (status, kind, body) = &answers[0];
            assert_eq!((*status, kind.as_str()), (200, "application/json"));
            let mut rows: Vec<Row> = body.parse_json_bytes().await.unwrap();
            rows.sort_unstable_by(|a, b| a.name.cmp(&b.name));
            let a = Row {
                directory: false,
                name: "a".into(),
            };
            let b = Row {
                directory: true,
                name: "b".into(),
            };
            let c = Row {
                directory: false,
                name: "c".into(),
            };
            let d = Row {
                directory: false,
                name: "d".into(),
            };
            let mut listed = vec![a, b, c];
            listed.extend(socket.map(|_| d));
            assert_eq!(rows, listed);
            let faults = answers[1..4].iter().map(|answer| answer.0);
            // The listing of a file answers the status of the kind that the
            // listing of each platform gives.
            let file = cfg_select! {
                windows => 500,
                _ => 400,
            };
            assert_eq!(faults.collect::<Vec<_>>(), [404, file, 400]);
            assert_eq!(
                (answers[4].0, answers[4].2.as_slice()),
                (200, &b"pond"[..])
            );
            assert_eq!(answers[5].0, 400);
            let spliced = u64::try_from(answers[6].2.len());
            assert_eq!((answers[6].0, spliced), (200, Ok(BUFFER + 1)));
        })
    }

    /// The `Documents and Settings` junction on the Windows system drive
    /// denies listing its target and still reads as a directory.
    #[cfg(windows)]
    #[test]
    fn junction() {
        use wasm_direct_core::{fs::FileType, futures::TryStreamExt};

        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let windows = crate::os::windows::system_windows_directory().unwrap();
        let (drive, _) = windows.split_once('\\').unwrap();
        let root = PathBuf::try_from(format!("{drive}\\")).unwrap();
        let name = "Documents and Settings";
        runtime.block_on(async {
            let entries = builtins::fs_stream::listdir(&root).await.unwrap();
            let entries = TryStreamExt::try_collect::<Vec<_>>(entries);
            let entries = entries.await.unwrap();
            let entry = entries.iter().find(|entry| {
                entry.name().unwrap_or_default().to_string_lossy() == name
            });
            let ty = entry.unwrap().ty();
            let kind = Filesystem::kind(&root.join(name)).await;
            let directory = matches!(kind, Ok(FileType::Directory));
            assert!(directory, "{ty:?} {kind:?}");
        })
    }
}
