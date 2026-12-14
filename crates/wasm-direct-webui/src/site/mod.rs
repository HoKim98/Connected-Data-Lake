//! The site of a console deployment or a release deployment.

use alloc::{format, string::String};
use core::net::SocketAddr;

use serde::Deserialize;
use wasm_direct_console::assets::Assets;
use wasm_direct_core::{path::PathBuf, result::Result};
use wasm_direct_http::{
    HttpHandle, HttpResponse,
    base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD},
};
use wasm_direct_static::directory::Directory;

use crate::consts::{
    AGENT, BROWSER, CONTENT_TYPE, INDEX, JOIN, MARKS, MOZILLA, SCRIPT,
    SEPARATOR, SHELL, TEXT, TOKEN, VIEWS,
};

/// Start the console's render-blocking styles and startup modules from the
/// response head.
const STARTUP_LINKS: &str = concat!(
    "</assets/style.css>; rel=preload; as=style; fetchpriority=high, ",
    "</assets/fonts.css>; rel=preload; as=style, ",
    "</assets/discovery.js>; rel=modulepreload; fetchpriority=high, ",
    "</assets/requests.js>; rel=modulepreload; fetchpriority=high, ",
    "</assets/accounts.js>; rel=modulepreload; fetchpriority=high, ",
    "</assets/app.js>; rel=modulepreload; fetchpriority=high, ",
    "</assets/presentation.js>; rel=modulepreload, ",
    "</assets/filesystem.js>; rel=modulepreload, ",
    "</assets/editor.js>; rel=modulepreload, ",
    "</assets/dashboard.js>; rel=modulepreload, ",
    "</assets/modec.js>; rel=modulepreload",
);

fn loopback_origin(controller_url: &str) -> Option<&str> {
    let origin = controller_url.trim_end_matches('/');
    let loopback = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
        .and_then(|authority| authority.parse::<SocketAddr>().ok())
        .is_some_and(|address| address.ip().is_loopback());
    loopback.then_some(origin)
}

/// Start the anonymous discovery request while the browser loads modules.
fn startup_links(controller_url: &str) -> String {
    if let Some(origin) = loopback_origin(controller_url) {
        format!(
            "<{origin}>; rel=preconnect; crossorigin, \
             <{origin}/v1/info>; rel=preload; as=fetch; crossorigin; fetchpriority=high, \
             {STARTUP_LINKS}"
        )
    } else {
        String::from(STARTUP_LINKS)
    }
}

/// Returns the HTTP origin in a form safe to interpolate into either shell.
fn script_origin(url: &str) -> Option<&str> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split('/').next()?;
    if !matches!(scheme, "http" | "https")
        || authority.is_empty()
        || !authority.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || b".-:[]".contains(&byte)
        })
    {
        return None;
    }
    url.get(..scheme.len() + 3 + authority.len())
}

// 교시: "아예 계정에 직접 초대받는 구현도 추가하라. 즉, 초대 링크를 받으면 그
// 즉시 로컬 컨트롤러가 해당 계정에 등록되도록 한다."
/// The direct invitation of an account in the JSON form of the token of its
/// link (`Invitation` of `crates/wasm-direct-controller`,
/// `src/account/mod.rs`): the key of the controller that minted it, the
/// issuer and the subject of the account, and the mint of that controller.
#[derive(Deserialize)]
struct Invitation {
    controller: String,
    issuer: String,
    mint: String,
    sub: String,
}

// 교시: "Web 배포 시 static 및 public 에 해당하는 리소스는 별도의 빈 SCRATCH
// 컨테이너 이미지에 단순 ADD/COPY 로 모두 담아 Pod 에서 image volume 형태로
// 마운트해 서빙해야 한다. 코드에선 이들 파일에 대한 하드코딩을 금지한다."
/// The site of a deployment: `/` and each path of a view of the page answer
/// the page of the console, or `/` alone answers the installation script of
/// the releases where the deployment names zero page, and every other path
/// answers the file it names in the asset volume.
pub struct Site {
    directory: Directory,
    index: String,
    views: &'static [&'static str],
}

impl Site {
    /// Serves the asset volume `assets.root` with `assets.document` at `/`
    /// and at each path of `VIEWS`, or `assets.installation` at `/` where
    /// `assets.document` stands empty.
    pub fn new(assets: Assets) -> Result<Self> {
        let Assets {
            document,
            installation,
            root,
            ..
        } = assets;
        let (index, views) = if document.is_empty() {
            (installation, [].as_slice())
        } else {
            (document, VIEWS.as_slice())
        };
        let directory = Directory::new(PathBuf::try_new(root)?);
        Ok(Self {
            directory,
            index,
            views,
        })
    }

    // 교시: "설치 파일 등 일체는 get.mobilex.kr 에서 제공해야 하며, 이 파일들은
    // 당연하겠지만 별도의 컨테이너 이미지 volume mount 로 제공한다."
    /// Answers `handle` through `Directory::send` of wasm-direct-static with
    /// the page or the installation script at `/`, with the page at each path
    /// whose first segment names a view or at `/join` on the console, and
    /// with the file of the request path everywhere else.
    pub async fn send(
        &self,
        handle: HttpHandle,
        controller_url: &str,
        release_manifest: &str,
        console_origin: &str,
    ) -> Result<HttpResponse> {
        let view = handle.path().split(SEPARATOR).nth(1);
        let path = match handle.path() {
            _ if view.is_some_and(|view| self.views.contains(&view)) => {
                self.index.clone()
            }
            path if path == INDEX
                || (path == "/join" && !self.views.is_empty()) =>
            {
                match Self::join(
                    &handle,
                    controller_url,
                    release_manifest,
                    console_origin,
                ) {
                    Some(script) => {
                        let mut response = handle.ok().await?;
                        response.append_header(CONTENT_TYPE, TEXT);
                        return response.body(script.into_bytes()).await;
                    }
                    None if !self.views.is_empty()
                        && Self::browser(&handle)
                        && handle.query_str().is_some_and(|query| {
                            query
                                .split('&')
                                .any(|field| field.starts_with(JOIN))
                        }) =>
                    {
                        return self
                            .directory
                            .send_asset_with_headers(
                                handle,
                                "/assets/join.html",
                                &[("cache-control", "no-store")],
                            )
                            .await;
                    }
                    None => self.index.clone(),
                }
            }
            path => String::from(path),
        };
        if !self.views.is_empty() && path == self.index {
            let links = startup_links(controller_url);
            self.directory
                .send_asset_with_headers(handle, &path, &[("link", &links)])
                .await
        } else if matches!(
            path.as_str(),
            "/assets/join.css" | "/assets/join.js"
        ) {
            self.directory
                .send_asset_with_headers(
                    handle,
                    &path,
                    &[("cache-control", "public, max-age=300")],
                )
                .await
        } else if path.starts_with("/assets/") {
            self.directory.send_asset(handle, &path).await
        } else {
            self.directory.send(handle, &path).await
        }
    }

    // 교시: "로컬 컨트롤러가 없으면 설치하라는 안내를 하게 하라. 브라우저에선
    // 레이아웃으로, CLI 에선 status code 와 메세지로."
    /// The script of the direct invitation that the query `join` of `handle`
    /// names, for a CLI client: one that sends neither `sec-fetch-mode` nor
    /// a `user-agent` of `Mozilla/` outside PowerShell (the browser rule of
    /// the invitation of the controller); `SCRIPT` filled with the token when
    /// it and each of its fields hold ASCII letters, digits and `MARKS`
    /// alone, else `None`, which answers the page.
    fn browser(handle: &HttpHandle) -> bool {
        let agent = handle.get_header_first(AGENT).unwrap_or_default();
        handle.get_header_first(BROWSER).is_some()
            || (agent.starts_with(MOZILLA) && !agent.contains(SHELL))
    }

    fn join(
        handle: &HttpHandle,
        controller_url: &str,
        release_manifest: &str,
        console_origin: &str,
    ) -> Option<String> {
        if Self::browser(handle) {
            return None;
        }
        let token = handle.query_str()?.strip_prefix(JOIN)?;
        let bytes = URL_SAFE_NO_PAD.decode(token).ok()?;
        let invitation: Invitation = serde_json::from_slice(&bytes).ok()?;
        let Invitation {
            controller,
            issuer,
            mint,
            sub,
        } = &invitation;
        let fields = [token, controller, issuer, mint, sub];
        let plain = fields.iter().all(|field| {
            field
                .chars()
                .all(|one| one.is_ascii_alphanumeric() || MARKS.contains(one))
        });
        if !plain {
            return None;
        }
        let controller = loopback_origin(controller_url)?;
        if script_origin(controller)? != controller {
            return None;
        }
        let release = script_origin(release_manifest)?;
        let console = script_origin(console_origin)?;
        Some(
            SCRIPT
                .replace("{controller}", controller)
                .replace("{release}", release)
                .replace("{console}", console)
                .replace(TOKEN, token),
        )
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
        HeaderMap, HttpClient, HttpHandle, HttpResponse, HttpRoutePattern,
        HttpServer, StaticHttpRouter,
    };

    use super::{STARTUP_LINKS, Site, startup_links};
    use crate::consts::{SCRIPT, TOKEN};

    /// The request paths of the case: the page of the console, a file, an
    /// absent name, the installation script of the releases, then a direct
    /// invitation of a CLI client and one whose issuer holds quotes and
    /// semicolons.
    const PATHS: [&str; 7] = [
        "/",
        "/src/lib.rs",
        "/absent",
        "/?releases",
        concat!(
            "/?join=eyJjb250cm9sbGVyIjoiNWQ2ZDQzMGYiLCJpc3N1ZXIiOiJodHRwczovL2",
            "F1dGgubW9iaWxleC5rci9yZWFsbXMvdGVzdCIsIm1pbnQiOiJiZDBjIiwic3ViIjoi",
            "MDU5YTczNTcifQ",
        ),
        concat!(
            "/?join=eyJjb250cm9sbGVyIjoiNWQ2ZDQzMGYiLCJpc3N1ZXIiOiJodHRwczovL2",
            "EnO3NoOyciLCJtaW50IjoiYmQwYyIsInN1YiI6IjA1OWE3MzU3In0",
        ),
        "/join",
    ];

    const SCRIPT_ASSET: &str = "/assets/app.js";
    const DOCUMENT_ASSET: &str = "/assets/index.html";
    const STYLESHEET_ASSET: &str = "/assets/style.css";
    const CONTROLLER: &str = "http://127.0.0.1:27832";
    const RELEASE: &str = "https://release.example";
    const CONSOLE: &str = "https://console.example";

    #[test]
    fn discovery_hints_only_loopback_origins() {
        assert!(
            startup_links("http://[::1]:17832/").starts_with(
                "<http://[::1]:17832>; rel=preconnect; crossorigin, \
                 <http://[::1]:17832/v1/info>; rel=preload; as=fetch; crossorigin; fetchpriority=high, "
            )
        );
        for controller_url in [
            "",
            "http://192.0.2.1:17832",
            "http://127.0.0.1:17832/path",
            "http://127.0.0.1:17832\r\n",
        ] {
            assert_eq!(startup_links(controller_url), STARTUP_LINKS);
        }
    }

    struct Asset {
        status: u16,
        kind: String,
        vary: String,
        encoding: String,
        link: String,
        body: Vec<u8>,
    }

    /// Answers each request with the site of the console deployment, or with
    /// the site of the release deployment under the query `releases`.
    async fn answer(handle: HttpHandle) -> Result<HttpResponse> {
        let (document, installation) = match handle.query_str() {
            Some("releases") => (String::new(), String::from("/src/lib.rs")),
            Some("console") => (String::from(DOCUMENT_ASSET), String::new()),
            _ => (String::from("/Cargo.toml"), String::new()),
        };
        let assets = Assets {
            document,
            installation,
            releases: String::new(),
            root: String::from("."),
            symbols: String::new(),
            winget: String::new(),
        };
        Site::new(assets)?
            .send(
                handle,
                CONTROLLER,
                "https://release.example/downloads/manifest.json",
                CONSOLE,
            )
            .await
    }

    /// Requests each path of `PATHS` over one connection to `address`.
    async fn fetch(
        address: SocketAddr,
    ) -> Result<(Vec<(u16, Vec<u8>)>, Vec<Asset>)> {
        let mut client = HttpClient::connect(address).await?;
        let mut answers = Vec::new();
        for path in PATHS {
            let response = client.get(path).send().await?.response().await?;
            let status = response.status();
            answers.push((status, response.body().await?));
        }
        let mut assets = Vec::new();
        for path in ["/?console", SCRIPT_ASSET, STYLESHEET_ASSET] {
            for accept in ["gzip, deflate, br", "gzip, deflate;q=0"] {
                let mut request = client.get(path);
                request.header("accept-encoding", accept)?;
                let response = request.send().await?.response().await?;
                let headers = response.headers();
                assets.push(Asset {
                    status: response.status(),
                    kind: String::from(
                        headers.get_str("content-type").unwrap_or_default(),
                    ),
                    vary: String::from(
                        headers.get_str("vary").unwrap_or_default(),
                    ),
                    encoding: String::from(
                        headers.get_str("content-encoding").unwrap_or_default(),
                    ),
                    link: String::from(
                        headers.get_str("link").unwrap_or_default(),
                    ),
                    body: response.body().await?,
                });
            }
        }
        client.close().await?;
        Ok((answers, assets))
    }

    #[test]
    fn sites_of_deployments() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], 17_312));
        runtime.block_on(async {
            let root = PathBuf::try_new(".").unwrap();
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
            let (answers, assets) = answers.unwrap();
            let manifest = manifest.unwrap();
            let token = PATHS[4].trim_start_matches("/?join=");
            let script = SCRIPT
                .replace("{controller}", CONTROLLER)
                .replace("{release}", RELEASE)
                .replace("{console}", CONSOLE)
                .replace(TOKEN, token);
            let expected = [
                (200, manifest.clone()),
                (200, lib.clone()),
                (404, Vec::new()),
                (200, lib),
                (200, script.into_bytes()),
                (200, manifest.clone()),
                (200, manifest),
            ];
            assert_eq!(answers, expected);
            for (pair, (path, kind)) in assets.chunks_exact(2).zip([
                (DOCUMENT_ASSET, "text/html; charset=utf-8"),
                (SCRIPT_ASSET, "text/javascript; charset=utf-8"),
                (STYLESHEET_ASSET, "text/css; charset=utf-8"),
            ]) {
                for asset in pair {
                    assert_eq!(asset.status, 200);
                    assert_eq!(asset.kind, kind);
                    assert_eq!(asset.vary, "accept-encoding");
                    if path == DOCUMENT_ASSET {
                        assert_eq!(
                            asset.link.strip_prefix(
                                "<http://127.0.0.1:27832>; rel=preconnect; crossorigin, \
                                 <http://127.0.0.1:27832/v1/info>; rel=preload; as=fetch; crossorigin; fetchpriority=high, "
                            ),
                            Some(STARTUP_LINKS)
                        );
                    } else {
                        assert!(asset.link.is_empty());
                    }
                }
                let compressed = &pair[0];
                let original = &pair[1];
                assert_eq!(compressed.encoding, "deflate");
                assert!(compressed.body.len() < original.body.len() / 2);
                assert!(original.encoding.is_empty());
                let file = root.join(path.trim_start_matches('/'));
                assert_eq!(original.body, fs::read(&file).await.unwrap());
            }
        });
    }
}
