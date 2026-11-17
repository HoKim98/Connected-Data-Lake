//! The catalog of a release deployment: the names of its downloads.

mod consts;

use alloc::{string::String, vec::Vec};

use wasm_direct_core::{result::Result, serde::BytesSerialize};
use wasm_direct_fs::listing::Listing;
use wasm_direct_http::{HttpHandle, HttpResponse};

use self::consts::{
    ACCESS_CONTROL_ALLOW_ORIGIN, ANY, CONTENT_TYPE, DOWNLOADS, JSON,
};

// 교시: "또한, 다운로드 버튼은 리눅스의 경우 배포판 별로 제공되어야 한다."
/// The catalog of a release store: the request path `/downloads/` answers
/// `200` with the JSON array of the names of its downloads in byte order.
pub struct Catalog {
    releases: String,
}

impl Catalog {
    /// Serves the catalog of the release store at the directory `releases`.
    pub const fn new(releases: String) -> Self {
        Self { releases }
    }

    // 교시: "설치 파일 등 일체는 get.mobilex.kr 에서 제공해야 하며"
    /// Answers `handle` with the names of the files of the `downloads` table
    /// of the store, read through the `Listing` of wasm-direct-fs, as one
    /// JSON array that the page of every origin reads; a store without the
    /// table answers `404`.
    pub async fn send(&self, handle: HttpHandle) -> Result<HttpResponse> {
        let Ok(listing) = Listing::of(&self.releases, DOWNLOADS).await else {
            return handle.not_found().await?.send().await;
        };
        let files = listing.entries().filter(|(_, directory)| !directory);
        let names = files.map(|(name, _)| name).collect::<Vec<_>>();
        let body = names.to_json_bytes().await?;
        let mut response = handle.ok().await?;
        response.append_header(ACCESS_CONTROL_ALLOW_ORIGIN, ANY);
        response.append_header(CONTENT_TYPE, JSON);
        response.body(body).await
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

    use super::Catalog;

    /// The request paths of the case: the catalog of the release store, then
    /// the catalog of an absent store.
    const PATHS: [&str; 2] = ["/downloads/", "/downloads/?absent"];

    /// The release store of the case.
    const RELEASES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/.catalog");

    /// Answers each request with the catalog of the release store, or with
    /// the catalog of an absent store under the query `absent`.
    async fn answer(handle: HttpHandle) -> Result<HttpResponse> {
        let releases = if handle.query_str() == Some("absent") {
            format!("{RELEASES}/absent")
        } else {
            String::from(RELEASES)
        };
        Catalog::new(releases).send(handle).await
    }

    /// Requests each path of `PATHS` over one connection to `address`.
    async fn fetch(address: SocketAddr) -> Result<Vec<(u16, String, String)>> {
        let mut client = HttpClient::connect(address).await?;
        let mut answers = Vec::new();
        for path in PATHS {
            let response = client.get(path).send().await?.response().await?;
            let origin =
                response.headers().get_str("access-control-allow-origin");
            let origin = String::from(origin.unwrap_or(""));
            let status = response.status();
            let body = String::from_utf8(response.body().await?).unwrap();
            answers.push((status, origin, body));
        }
        client.close().await?;
        Ok(answers)
    }

    #[test]
    fn catalog_of_releases() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], 47_316));
        runtime.block_on(async {
            let writer = Writer::new(RELEASES);
            writer.write("downloads/b.deb", b"de").await.unwrap();
            writer.write("downloads/a.winget", b"abc").await.unwrap();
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
            let expected = [
                (
                    200,
                    String::from("*"),
                    String::from(r#"["a.winget","b.deb"]"#),
                ),
                (404, String::new(), String::new()),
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
