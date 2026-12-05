//! The files of a static directory, each answered over HTTP with its media
//! type and its length.

mod consts;

use miniz_oxide::deflate::compress_to_vec_zlib;
use wasm_direct_core::{
    fs::{File, FileOptions},
    path::PathBuf,
    result::Result,
};
use wasm_direct_http::{HttpHandle, HttpResponse};

use crate::media_type::MediaType;

use self::consts::{
    ACCEPT_ENCODING, BUFFER, COMPRESSIBLE, COMPRESSIBLE_TYPES,
    CONTENT_ENCODING, CONTENT_TYPE, DEFLATE, DOT_SEGMENTS, NUL, SEPARATORS,
    VARY,
};

// 교시: "Web 배포 시 static 및 public 에 해당하는 리소스는 별도의 빈 SCRATCH
// 컨테이너 이미지에 단순 ADD/COPY 로 모두 담아 Pod 에서 image volume 형태로
// 마운트해 서빙해야 한다. 코드에선 이들 파일에 대한 하드코딩을 금지한다."
/// A static directory, such as an image volume mounted into a Pod: each
/// regular file under it answers with `200`, its media type and its length;
/// a file of up to one answer buffer reads in one eDMA work and leaves
/// beside its head in one send, and the bytes of a larger file go from the
/// file to the connection through one eDMA splice.
pub struct Directory {
    root: PathBuf,
}

impl Directory {
    /// Serves the files under the directory `root`.
    pub const fn new(root: PathBuf) -> Self {
        Self { root }
    }

    // 교시: "wasm-direct-core, wasm-direct-http 를 쓰지 않고 니놈 새끼들이 감히
    // 지좆대로 구현을 쳐 해서 코드가 씨발 개판이 돼가는 모습을 더는 보고있을 수
    // 없다." and "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각
    // 반응하고"
    /// Answers `handle` with the file at `path` under the root: the file opens
    /// read-only with its metadata in one eDMA work, and its media type and
    /// its length head the answer. A file of up to one answer buffer reads in
    /// one eDMA work and leaves through the buffered answer of
    /// wasm-direct-http, beside its head in one send, and a read fault
    /// answers its own status; `copy_from_file` of wasm-direct-http splices
    /// the bytes of a larger file into the connection. A path holding a `.`
    /// or `..` segment or a NUL byte, a directory and an absent name answer
    /// `404`.
    pub async fn send(
        &self,
        handle: HttpHandle,
        path: &str,
    ) -> Result<HttpResponse> {
        self.send_file(handle, path, false, &[]).await
    }

    /// Negotiates deflate for bounded HTML, JavaScript and CSS assets.
    pub async fn send_asset(
        &self,
        handle: HttpHandle,
        path: &str,
    ) -> Result<HttpResponse> {
        self.send_asset_with_headers(handle, path, &[]).await
    }

    /// Adds headers to a successful asset response before sending its body.
    pub async fn send_asset_with_headers(
        &self,
        handle: HttpHandle,
        path: &str,
        headers: &[(&str, &str)],
    ) -> Result<HttpResponse> {
        self.send_file(handle, path, true, headers).await
    }

    async fn send_file(
        &self,
        handle: HttpHandle,
        path: &str,
        asset: bool,
        headers: &[(&str, &str)],
    ) -> Result<HttpResponse> {
        let inside = !path.contains(NUL)
            && path
                .split(SEPARATORS)
                .all(|segment| !DOT_SEGMENTS.contains(&segment));
        let file = if inside {
            let path = self.root.join(path.trim_start_matches(SEPARATORS));
            let options = FileOptions::default().read_only();
            File::open(&path, options).await.ok()
        } else {
            None
        };
        let kind = MediaType::of(path);
        let vary = asset
            && COMPRESSIBLE_TYPES
                .iter()
                .any(|prefix| kind.starts_with(prefix))
            && file.as_ref().is_some_and(|file| {
                file.metadata.is_file()
                    && COMPRESSIBLE.contains(&file.metadata.size)
            });
        let compress = vary
            && handle
                .get_header_first(ACCEPT_ENCODING)
                .is_some_and(accepts_deflate);
        match file {
            Some(file)
                if !compress
                    && file.metadata.is_file()
                    && file.metadata.size > BUFFER =>
            {
                let mut response = handle.ok().await?;
                response.append_header(CONTENT_TYPE, &kind);
                for (name, value) in headers {
                    response.append_header(name, value);
                }
                if vary {
                    response.append_header(VARY, ACCEPT_ENCODING);
                }
                response.set_content_length(file.metadata.size);
                response.copy_from_file(file).await
            }
            Some(file) => {
                let bytes = match file.metadata.is_file() {
                    true => Some(file.read().await),
                    false => None,
                };
                if let Err(error) = file.close().await {
                    ::wasm_direct_core::tracing::warn!(
                        "failed to close a file: {error}"
                    );
                }
                match bytes {
                    Some(Ok(mut bytes)) => {
                        let mut response = handle.ok().await?;
                        response.append_header(CONTENT_TYPE, &kind);
                        for (name, value) in headers {
                            response.append_header(name, value);
                        }
                        if vary {
                            response.append_header(VARY, ACCEPT_ENCODING);
                        }
                        if compress {
                            let encoded = compress_to_vec_zlib(&bytes, 1);
                            if encoded.len() < bytes.len() {
                                response
                                    .append_header(CONTENT_ENCODING, DEFLATE);
                                bytes = encoded;
                            }
                        }
                        response.body(bytes).await
                    }
                    Some(Err(error)) => Ok(handle.handle_error(error).await),
                    None => handle.not_found().await?.send().await,
                }
            }
            None => handle.not_found().await?.send().await,
        }
    }
}

fn accepts_deflate(header: &str) -> bool {
    header.split(',').any(|item| {
        let mut parts = item.split(';');
        parts
            .next()
            .is_some_and(|name| name.trim().eq_ignore_ascii_case(DEFLATE))
            && parts.all(|parameter| {
                parameter
                    .trim()
                    .split_once('=')
                    .is_some_and(|(name, value)| {
                        name.trim().eq_ignore_ascii_case("q")
                            && value.trim().parse::<f32>().is_ok_and(
                                |quality| quality > 0.0 && quality <= 1.0,
                            )
                    })
            })
    })
}

#[cfg(test)]
mod cases {
    use alloc::{string::String, vec, vec::Vec};
    use core::net::SocketAddr;

    use wasm_direct_core::{
        RuntimeBuilder, builtins,
        default::TryDefault,
        fs::{self, File},
        futures::future::join,
        path::PathBuf,
        result::Result,
    };
    use wasm_direct_http::{
        HeaderMap, HttpClient, HttpHandle, HttpRoutePattern, HttpServer,
        StaticHttpRouter,
    };

    use super::{Directory, accepts_deflate};

    #[test]
    fn negotiates_explicit_deflate() {
        for header in ["gzip, deflate, br", " DEFLaTE ; Q = 0.5 "] {
            assert!(accepts_deflate(header));
        }
        for header in
            ["", "gzip, br", "deflate;q=0", "deflate;q=2", "deflate;q=x"]
        {
            assert!(!accepts_deflate(header));
        }
    }

    /// The status, the media type and the body of each answer.
    type Answers = Vec<(u16, Option<String>, Vec<u8>)>;

    /// The request paths of the case: two files, then a directory, the root,
    /// an absent name, a `..` and a `.` segment, and the two paths `answer`
    /// replaces.
    const PATHS: [&str; 9] = [
        "/Cargo.toml",
        "//src/directory/consts.rs?a=b",
        "/src",
        "/",
        "/absent",
        "/src/../Cargo.toml",
        "/src/./directory/consts.rs",
        "/backslash",
        "/nul",
    ];

    /// The files the case writes under the directory of this crate, each
    /// with its size in bytes: below one TCP segment, one page, one answer
    /// buffer and one byte above it.
    const WRITTEN: [(&str, usize); 4] = [
        ("/.case-400", 400),
        ("/.case-4096", 4_096),
        ("/.case-65536", 65_536),
        ("/.case-65537", 65_537),
    ];

    /// Answers each request with the file the request path names under the
    /// directory of this crate, or with the paths `/backslash` and `/nul`
    /// in place of the request paths of the same names.
    async fn answer(
        handle: HttpHandle,
        root: PathBuf,
    ) -> Result<wasm_direct_http::HttpResponse> {
        let path = match handle.path() {
            "/backslash" => String::from("/src\\..\\Cargo.toml"),
            "/nul" => String::from("/src/.\0./Cargo.toml"),
            path => String::from(path),
        };
        Directory::new(root).send(handle, &path).await
    }

    /// Requests each path of `PATHS`, then each file of `WRITTEN`, over one
    /// connection to `address`.
    async fn fetch(address: SocketAddr) -> Result<Answers> {
        let mut client = HttpClient::connect(address).await?;
        let mut answers = Vec::new();
        for path in PATHS.into_iter().chain(WRITTEN.map(|(path, _)| path)) {
            let request = client.get(path).send().await?;
            let response = request.response().await?;
            let status = response.status();
            let headers = response.headers();
            let kind = headers.get_str("content-type").map(String::from);
            let body = response.body().await?;
            answers.push((status, kind, body));
        }
        client.close().await?;
        Ok(answers)
    }

    #[test]
    fn files_of_a_directory() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], 17_311));
        runtime.block_on(async {
            let root = PathBuf::try_new(".").unwrap();
            let manifest = fs::read(&root.join("Cargo.toml")).await.unwrap();
            let consts = root.join("src/directory/consts.rs");
            let consts = fs::read(&consts).await.unwrap();
            let written = WRITTEN
                .map(|(path, _)| root.join(path.trim_start_matches('/')));
            for (path, (_, size)) in written.iter().zip(WRITTEN) {
                let file = File::create(path, false).await.unwrap();
                file.write_all(vec![0; size]).await.unwrap();
                file.close().await.unwrap();
            }
            let router = StaticHttpRouter::<()>::default();
            let mut server = HttpServer::bind_with_router(address, 8, router)
                .await
                .unwrap();
            let route = HttpRoutePattern::from_static("^/");
            server.register((), route, move || {
                let root = root.clone();
                Some(move |handle| answer(handle, root.clone()))
            });
            let server = async move {
                server.handle().await?;
                server.close().await
            };
            let (server, answers) = join(server, fetch(address)).await;
            for path in &written {
                builtins::fs::unlink(path).await.unwrap();
            }
            server.unwrap();
            let answers = answers.unwrap();
            let octets = Some(String::from("application/octet-stream"));
            assert_eq!(answers[0], (200, octets.clone(), manifest));
            assert_eq!(answers[1], (200, octets.clone(), consts));
            for answer in &answers[2..PATHS.len()] {
                assert_eq!((answer.0, answer.2.len()), (404, 0));
            }
            let files = answers[PATHS.len()..].iter().zip(WRITTEN);
            for (answer, (_, size)) in files {
                assert_eq!(answer, &(200, octets.clone(), vec![0; size]));
            }
        });
    }
}
