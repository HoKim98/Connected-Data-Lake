//! The site of a console deployment or a release deployment.

use alloc::string::String;

use wasm_direct_console::assets::Assets;
use wasm_direct_core::{path::PathBuf, result::Result};
use wasm_direct_http::{HttpHandle, HttpResponse};
use wasm_direct_static::directory::Directory;

use crate::consts::INDEX;

// 교시: "Web 배포 시 static 및 public 에 해당하는 리소스는 별도의 빈 SCRATCH
// 컨테이너 이미지에 단순 ADD/COPY 로 모두 담아 Pod 에서 image volume 형태로
// 마운트해 서빙해야 한다. 코드에선 이들 파일에 대한 하드코딩을 금지한다."
/// The site of a deployment: `/` answers the page of the console, or the
/// installation script of the releases where the deployment names zero page,
/// and every other path answers the file it names in the asset volume.
pub struct Site {
    directory: Directory,
    index: String,
}

impl Site {
    /// Serves the asset volume `assets.root` with `assets.document` at `/`,
    /// or `assets.installation` where `assets.document` stands empty.
    pub fn new(assets: Assets) -> Result<Self> {
        let Assets {
            document,
            installation,
            root,
            ..
        } = assets;
        let index = if document.is_empty() {
            installation
        } else {
            document
        };
        let directory = Directory::new(PathBuf::try_new(root)?);
        Ok(Self { directory, index })
    }

    // 교시: "설치 파일 등 일체는 get.mobilex.kr 에서 제공해야 하며, 이 파일들은
    // 당연하겠지만 별도의 컨테이너 이미지 volume mount 로 제공한다."
    /// Answers `handle` through `Directory::send` of wasm-direct-static with
    /// the page or the installation script at `/` and with the file of the
    /// request path everywhere else.
    pub async fn send(&self, handle: HttpHandle) -> Result<HttpResponse> {
        let path = match handle.path() {
            INDEX => self.index.clone(),
            path => String::from(path),
        };
        self.directory.send(handle, &path).await
    }
}

#[cfg(test)]
mod cases {
    use alloc::{string::String, vec::Vec};
    use core::net::SocketAddr;

    use wasm_direct_console::assets::Assets;
    use wasm_direct_core::{
        RuntimeBuilder, default::TryDefault, fs, futures::future::join,
        path::PathBuf, result::Result,
    };
    use wasm_direct_http::{
        HttpClient, HttpHandle, HttpResponse, HttpRoutePattern, HttpServer,
        StaticHttpRouter,
    };

    use super::Site;

    /// The request paths of the case: the page of the console, a file, an
    /// absent name, then the installation script of the releases.
    const PATHS: [&str; 4] = ["/", "/src/lib.rs", "/absent", "/?releases"];

    /// Answers each request with the site of the console deployment, or with
    /// the site of the release deployment under the query `releases`.
    async fn answer(handle: HttpHandle) -> Result<HttpResponse> {
        let (document, installation) = if handle.query_str() == Some("releases")
        {
            (String::new(), String::from("/src/lib.rs"))
        } else {
            (String::from("/Cargo.toml"), String::new())
        };
        let assets = Assets {
            document,
            installation,
            releases: String::new(),
            root: String::from(env!("CARGO_MANIFEST_DIR")),
            symbols: String::new(),
            winget: String::new(),
        };
        Site::new(assets)?.send(handle).await
    }

    /// Requests each path of `PATHS` over one connection to `address`.
    async fn fetch(address: SocketAddr) -> Result<Vec<(u16, Vec<u8>)>> {
        let mut client = HttpClient::connect(address).await?;
        let mut answers = Vec::new();
        for path in PATHS {
            let response = client.get(path).send().await?.response().await?;
            let status = response.status();
            answers.push((status, response.body().await?));
        }
        client.close().await?;
        Ok(answers)
    }

    #[test]
    fn sites_of_deployments() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], 47_312));
        runtime.block_on(async {
            let root = PathBuf::try_new(env!("CARGO_MANIFEST_DIR")).unwrap();
            let manifest = fs::read(&root.join("Cargo.toml")).await;
            let lib = fs::read(&root.join("src/lib.rs")).await.unwrap();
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
            let answers = answers.unwrap();
            let expected = [
                (200, manifest.unwrap()),
                (200, lib.clone()),
                (404, Vec::new()),
                (200, lib),
            ];
            assert_eq!(answers, expected);
        });
    }
}
