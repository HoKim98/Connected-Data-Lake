//! The filesystem subsystem of the controller.

mod consts;

use alloc::{string::String, vec::Vec};

use serde::{Deserialize, Serialize};
use wasm_direct_core::{
    builtins,
    clap::{Arg, ArgAction, ArgMatches, Command},
    error::bail,
    fs::{File, FileOptions, FileType},
    futures::TryStreamExt,
    path::PathBuf,
    result::Result,
    serde::BytesSerialize,
};
use wasm_direct_http::{HttpHandle, HttpResponse};

use crate::http::Http;

use self::consts::{BUFFER, CONTENT_TYPE, DOTS, ENV, ID, JSON, OPEN, ROUTE};

/// The query of a request: the directory it lists or the file it opens.
#[derive(Deserialize)]
struct Query {
    path: PathBuf,
}

/// One entry of a directory: its name and whether it opens as a directory.
#[derive(Serialize)]
struct Entry {
    directory: bool,
    name: String,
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
        command.arg(switch)
    }

    // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각
    // 반응하고"
    /// Registers the listing at `GET /v1/files` and the bytes of a file at
    /// `GET /v1/files/content` of the local HTTP owner when the switch stands
    /// in `switches`; each path of a request goes through `reach` first, the
    /// path that reaches it without crossing a drive of this controller.
    pub fn register<R>(http: &mut Http, switches: &ArgMatches, reach: R)
    where
        R: AsyncFn(PathBuf) -> Result<PathBuf> + Copy + 'static,
    {
        if switches.get_flag(ID) {
            http.register(ROUTE, move || {
                Some(move |handle| Self::send(handle, reach))
            });
            http.register(OPEN, move || {
                Some(move |handle| Self::open(handle, reach))
            })
        }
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
        let file = match Self::file(&handle, reach).await {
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
        let mut response = Http::ok(handle).await?;
        response.append_header(CONTENT_TYPE, JSON);
        response.body(body).await
    }

    /// Lists in JSON the entries of the directory of the query of `handle`,
    /// through `reach`, without its own two dots; an entry of a kind other
    /// than a directory or a file, such as a link, opens as a directory when
    /// its target, through `reach`, reads as one by the kind of the whole
    /// `S_IFMT` field, so a socket or a device lists as a file.
    async fn list<R>(handle: &HttpHandle, reach: R) -> Result<Vec<u8>>
    where
        R: AsyncFn(PathBuf) -> Result<PathBuf>,
    {
        let Query { path } = handle.query()?;
        let path = reach(path).await?;
        let entries = builtins::fs_stream::listdir(&path).await?;
        let entries: Vec<_> = entries.try_collect().await?;
        let mut listing = Vec::with_capacity(entries.len());
        for entry in &entries {
            let name = entry.name().unwrap_or_default().to_string_lossy();
            if DOTS.contains(&&*name) {
                continue;
            }
            let directory = match entry.ty() {
                FileType::Directory => true,
                FileType::File => false,
                _ => match reach(path.join(&name)).await {
                    Ok(target) => Self::kind(&target)
                        .await
                        .is_ok_and(|kind| matches!(kind, FileType::Directory)),
                    Err(_) => false,
                },
            };
            let name = name.into_owned();
            listing.push(Entry { directory, name });
        }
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
        consts::{BUFFER, ID, OPEN, ROUTE},
    };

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

    /// The junction `C:\Documents and Settings` of every Windows denies the
    /// listing of its target to every user and still reads as a directory.
    #[cfg(windows)]
    #[test]
    fn junction() {
        use wasm_direct_core::{fs::FileType, futures::TryStreamExt};

        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let root = PathBuf::try_from("C:\\").unwrap();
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
