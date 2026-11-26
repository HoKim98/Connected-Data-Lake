//! The blobs of a release deployment, each answered with its contents under
//! the name of its download.

mod consts;

use alloc::{format, string::String, vec::Vec};

use wasm_direct_core::{
    fs::{self, File, FileOptions},
    result::Result,
};
use wasm_direct_fs::{
    listing::Listing, name::Name, object_path::ObjectPath, row::Row,
    row_path::RowPath,
};
use wasm_direct_http::{HttpHandle, HttpMethod, HttpResponse};

use self::consts::{
    ACCESS_CONTROL_ALLOW_ORIGIN, ANY, ATTACHMENT, BLOB, BLOBS,
    CONTENT_DISPOSITION, DOWNLOADS, QUOTE, SEPARATOR,
};

// 교시: "HTTP 307 로 https://get.mobilex.kr/downloads/blobs/<sha256sum>.blob
// 를 실제로 다운로드하게 하고, 사용자 입장에서의 파일명은
// wasm-direct-installer-windows-11-x86_64.winget 처럼 downloads/ 뒤의 파일명을
// 그대로 사용하게 한다. deb 등 나머지 OS 패키지도 동일하게 한다."
/// The blobs of a release store: the request path
/// `/downloads/blobs/<sha256sum>.blob` answers `200` with the contents of
/// the object key `<sha256sum>` under the name of the download that holds
/// them.
pub struct Blobs {
    releases: String,
}

impl Blobs {
    /// Serves the blobs of the release store at the directory `releases`.
    pub const fn new(releases: String) -> Self {
        Self { releases }
    }

    /// Answers `handle` with the blob of the request path: the download of
    /// the object key names the file through `content-disposition`, the
    /// contents carried in its row go as the body, and larger contents go
    /// from the object file of the key to the connection through one eDMA
    /// splice of `copy_from_file`. A `HEAD` answers the name alone, ahead of
    /// any body length. A path outside the blob form and a key that no
    /// download holds answer `404`.
    pub async fn send(&self, handle: HttpHandle) -> Result<HttpResponse> {
        let head = matches!(*handle.method(), HttpMethod::HEAD);
        let key = handle.path().strip_prefix(BLOBS);
        let key = key.and_then(|blob| blob.strip_suffix(BLOB));
        let found = match key {
            Some(key) => self.find(key).await.ok().flatten(),
            None => None,
        };
        let Some((name, row)) = found else {
            return handle.not_found().await?.send().await;
        };
        let row = Row::decode(&row)?;
        let disposition = format!("{ATTACHMENT}{QUOTE}{name}{QUOTE}");
        let mut response = handle.ok().await?;
        // 교시: "컨트롤러 없는 콘솔에 들어가봐라. 설치 명령어 복사하기 버튼이나
        // 다른 운영체제 설치법 버튼 눌러봐라." The installation page of the
        // console reads the installer list of a blob from its own origin.
        response.append_header(ACCESS_CONTROL_ALLOW_ORIGIN, ANY);
        response.append_header(CONTENT_DISPOSITION, &disposition);
        if head {
            return response.send().await;
        }
        match row.contents() {
            Some(contents) => response.body(contents).await,
            None => {
                let object = ObjectPath::new(&self.releases, row.key())?;
                let options = FileOptions::default().read_only();
                let file = File::open(&object.object()?, options).await?;
                response.set_content_length(file.metadata.size);
                response.copy_from_file(file).await
            }
        }
    }

    /// Answers the name and the row of the first download in byte order that
    /// holds the object key `key`, one eDMA read of a row file each.
    async fn find(&self, key: &str) -> Result<Option<(String, Vec<u8>)>> {
        let listing = Listing::of(&self.releases, DOWNLOADS).await?;
        let files = listing.entries().filter(|(_, directory)| !directory);
        for (name, _) in files {
            let path = format!("{DOWNLOADS}{SEPARATOR}{name}");
            let path = RowPath::new(&self.releases, &Name::new(&path)?)?;
            let row = fs::read(&path.row()?).await?;
            if Row::decode(&row)?.key() == key {
                return Ok(Some((name.into(), row)));
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod cases {
    use alloc::{format, string::String, vec, vec::Vec};
    use core::net::SocketAddr;

    use wasm_direct_core::{
        RuntimeBuilder, builtins::fs, default::TryDefault,
        futures::future::join, path::PathBuf, result::Result,
    };
    use wasm_direct_fs::{
        deleter::Deleter, name::Name, object_path::ObjectPath, row::Row,
        row_path::RowPath, writer::Writer,
    };
    use wasm_direct_http::{
        HeaderMap, HttpClient, HttpHandle, HttpResponse, HttpRoutePattern,
        HttpServer, StaticHttpRouter,
    };

    use super::Blobs;

    /// The release store of the case.
    const RELEASES: &str = ".blobs";

    /// Answers each request with the blobs of the release store.
    async fn answer(handle: HttpHandle) -> Result<HttpResponse> {
        Blobs::new(String::from(RELEASES)).send(handle).await
    }

    /// Requests each path of `paths` over one connection to `address`.
    async fn fetch(
        address: SocketAddr,
        paths: &[String],
    ) -> Result<Vec<(u16, String, Vec<u8>)>> {
        let mut client = HttpClient::connect(address).await?;
        let mut answers = Vec::new();
        for path in paths {
            let response = client.get(path).send().await?.response().await?;
            let headers = response.headers();
            let disposition = headers.get_str("content-disposition");
            let disposition = String::from(disposition.unwrap_or(""));
            let status = response.status();
            answers.push((status, disposition, response.body().await?));
        }
        client.close().await?;
        Ok(answers)
    }

    #[test]
    fn blobs_of_releases() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], 17_314));
        runtime.block_on(async {
            let writer = Writer::new(RELEASES);
            let carried = b"abc".to_vec();
            let row = writer.write("downloads/a.winget", &carried).await;
            let row = row.unwrap();
            let carried_key = String::from(Row::decode(&row).unwrap().key());
            let object = vec![7; 5_000];
            let row = writer.write("downloads/b.deb", &object).await.unwrap();
            let object_key = String::from(Row::decode(&row).unwrap().key());
            let paths = [
                format!("/downloads/blobs/{carried_key}.blob"),
                format!("/downloads/blobs/{object_key}.blob"),
                format!("/downloads/blobs/{}.blob", "0".repeat(64)),
                String::from("/downloads/blobs/absent"),
            ];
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
            let (server, answers) = join(server, fetch(address, &paths)).await;
            server.unwrap();
            let named = |name| format!("attachment; filename=\"{name}\"");
            let expected = [
                (200, named("a.winget"), carried),
                (200, named("b.deb"), object),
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
            let shard = ObjectPath::new(RELEASES, &object_key).unwrap();
            fs::unlink(&shard.object().unwrap()).await.unwrap();
            let shard = PathBuf::try_from(String::from(&*shard)).unwrap();
            fs::rmdir(&shard).await.unwrap();
            for directory in ["/objects", "/table", ""] {
                let directory = format!("{RELEASES}{directory}");
                let directory = PathBuf::try_from(directory).unwrap();
                fs::rmdir(&directory).await.unwrap();
            }
        });
    }
}
