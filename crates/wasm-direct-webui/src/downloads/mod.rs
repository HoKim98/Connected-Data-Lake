//! The downloads of a release deployment, each package answered with HTTP 307
//! to its blob and each JSON document of the releases with its contents.

mod consts;

use alloc::{format, string::String, vec::Vec};

use wasm_direct_core::{
    fs::{self, File, FileOptions},
    result::Result,
};
use wasm_direct_fs::{
    name::Name, object_path::ObjectPath, row::Row, row_path::RowPath,
    stat::Stat,
};
use wasm_direct_http::{HttpHandle, HttpResponse};

use self::consts::{
    ACCESS_CONTROL_ALLOW_ORIGIN, ANY, BLOB, BLOBS, DOCUMENT, LOCATION, SCHEME,
    SEPARATOR, TEMPORARY_REDIRECT,
};

// 교시: "Windows winget 설치 패키지 링크는
// https://get.mobilex.kr/downloads/wasm-direct-installer-windows-11-x86_64.msix
// (설치 프로그램),
// https://get.mobilex.kr/downloads/wasm-direct-installer-windows-11-x86_64.winget
// (설치 패키지) 등으로 하는데, HTTP 307 로
// https://get.mobilex.kr/downloads/blobs/<sha256sum>.blob 를 실제로
// 다운로드하게 하고, 사용자 입장에서의 파일명은
// wasm-direct-installer-windows-11-x86_64.winget 처럼 downloads/ 뒤의 파일명을
// 그대로 사용하게 한다. deb 등 나머지 OS 패키지도 동일하게 한다."
// 교시: "컨트롤러는 30분 단위 주기로 버전을 확인해 무중단 롤아웃을 한다." and
// "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든 제어가 즉각 가능하게
// 한다."
/// The downloads of a release store: the request path `/downloads/<name>`
/// of a package answers `307` to
/// `https://<host>/downloads/blobs/<sha256sum>.blob` on the host of the
/// request, the
/// blob of the contents of the store file `downloads/<name>`, and the path of
/// a JSON document of the releases (the manifest and the package names the
/// update owners of the installed controllers read) answers `200` with those
/// contents.
pub struct Downloads {
    releases: String,
}

impl Downloads {
    /// Serves the downloads of the release store at the directory `releases`.
    pub const fn new(releases: String) -> Self {
        Self { releases }
    }

    /// Answers `handle` with `307` to the blob of the store file of the
    /// request path: the object key of its row, the SHA-256 of its contents
    /// in lowercase hexadecimal, comes from one eDMA read of the row file
    /// through `Stat::of` of wasm-direct-fs. The path of a JSON document
    /// answers `200` with the contents carried in its row, and larger
    /// contents go from the object file of the key to the connection through
    /// one eDMA splice of `copy_from_file`. A name absent from the store
    /// answers `404`.
    pub async fn send(&self, handle: HttpHandle) -> Result<HttpResponse> {
        let name = handle.path().trim_start_matches(SEPARATOR);
        if name.ends_with(DOCUMENT) {
            let Some(row) = self.row(name).await.ok() else {
                return handle.not_found().await?.send().await;
            };
            let row = Row::decode(&row)?;
            let mut response = handle.ok().await?;
            return match row.contents() {
                Some(contents) => response.body(contents).await,
                None => {
                    let object = ObjectPath::new(&self.releases, row.key())?;
                    let options = FileOptions::default().read_only();
                    let file = File::open(&object.object()?, options).await?;
                    response.set_content_length(file.metadata.size);
                    response.copy_from_file(file).await
                }
            };
        }
        match Stat::of(&self.releases, name).await.ok() {
            Some(stat) => {
                let (host, key) = (handle.host(), stat.key());
                let location = format!("{SCHEME}{host}{BLOBS}{key}{BLOB}");
                let mut response = handle.response(TEMPORARY_REDIRECT).await?;
                // A page of another origin follows the redirection only
                // when the redirection itself opens to it.
                response.append_header(ACCESS_CONTROL_ALLOW_ORIGIN, ANY);
                response.append_header(LOCATION, &location);
                response.send().await
            }
            None => handle.not_found().await?.send().await,
        }
    }

    /// Answers the row of the store file `name` through one eDMA read of its
    /// row file.
    async fn row(&self, name: &str) -> Result<Vec<u8>> {
        let path = RowPath::new(&self.releases, &Name::new(name)?)?;
        fs::read(&path.row()?).await
    }
}

#[cfg(test)]
mod cases {
    use alloc::{format, string::String, vec::Vec};
    use core::net::SocketAddr;

    use wasm_direct_core::{
        RuntimeBuilder, builtins::fs, default::TryDefault,
        futures::future::join, path::PathBuf, result::Result,
    };
    use wasm_direct_fs::{
        deleter::Deleter, name::Name, row_path::RowPath, writer::Writer,
    };
    use wasm_direct_http::{
        HeaderMap, HttpClient, HttpHandle, HttpResponse, HttpRoutePattern,
        HttpServer, StaticHttpRouter,
    };

    use super::Downloads;

    /// The request paths of the case: a download, a JSON document, then an
    /// absent name and an absent document.
    const PATHS: [&str; 4] = [
        "/downloads/a.winget",
        "/downloads/manifest.json",
        "/downloads/absent",
        "/downloads/absent.json",
    ];

    /// The release store of the case.
    const RELEASES: &str = ".downloads";

    /// Answers each request with the downloads of the release store.
    async fn answer(handle: HttpHandle) -> Result<HttpResponse> {
        Downloads::new(String::from(RELEASES)).send(handle).await
    }

    /// Requests each path of `PATHS` over one connection to `address`.
    async fn fetch(address: SocketAddr) -> Result<Vec<(u16, String, Vec<u8>)>> {
        let mut client = HttpClient::connect(address).await?;
        let mut answers = Vec::new();
        for path in PATHS {
            let response = client.get(path).send().await?.response().await?;
            let location = response.headers().get_str("location");
            let location = String::from(location.unwrap_or(""));
            let status = response.status();
            answers.push((status, location, response.body().await?));
        }
        client.close().await?;
        Ok(answers)
    }

    #[test]
    fn downloads_of_releases() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], 17_313));
        runtime.block_on(async {
            let writer = Writer::new(RELEASES);
            writer.write("downloads/a.winget", b"abc").await.unwrap();
            writer
                .write("downloads/manifest.json", b"[]")
                .await
                .unwrap();
            let router = StaticHttpRouter::<()>::default();
            let mut server = HttpServer::bind_with_router(address, 8, router)
                .await
                .unwrap();
            let route = HttpRoutePattern::from_static("^/");
            server.register((), route, || Some(answer));
            let server = async move {
                server.handle().await?;
                server.close().await
            };
            let (server, answers) = join(server, fetch(address)).await;
            server.unwrap();
            let key = concat!(
                "ba7816bf8f01cfea414140de5dae2223",
                "b00361a396177a9cb410ff61f20015ad",
            );
            let expected = [
                (
                    307,
                    format!("https://localhost/downloads/blobs/{key}.blob"),
                    Vec::new(),
                ),
                (200, String::new(), b"[]".to_vec()),
                (404, String::new(), Vec::new()),
                (404, String::new(), Vec::new()),
            ];
            assert_eq!(answers.unwrap(), expected);
            Deleter::new(RELEASES).delete("downloads").await.unwrap();
            let name = Name::new("downloads").unwrap();
            let table = RowPath::new(RELEASES, &name).unwrap();
            let bucket = PathBuf::try_from(String::from(&*table)).unwrap();
            let bucket = PathBuf::try_from(bucket.parent().unwrap());
            fs::rmdir(&bucket.unwrap()).await.unwrap();
            for directory in ["/table", ""] {
                let directory = format!("{RELEASES}{directory}");
                let directory = PathBuf::try_from(directory).unwrap();
                fs::rmdir(&directory).await.unwrap();
            }
        });
    }
}
