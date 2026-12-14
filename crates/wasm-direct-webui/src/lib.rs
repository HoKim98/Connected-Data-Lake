//! The console guest of Connected Data Lake, served by the wasm-direct
//! gateway on wasm-direct-core eDMA.
#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

mod config;
mod consts;

// 교시: "설치 파일 등 일체는 get.mobilex.kr 에서 제공해야 하며, 이 파일들은
// 당연하겠지만 별도의 컨테이너 이미지 volume mount 로 제공한다."
pub mod blobs;
// 교시: "또한, 다운로드 버튼은 리눅스의 경우 배포판 별로 제공되어야 한다."
pub mod catalog;
pub mod downloads;
// 교시: "콘솔은 리소스 취합과 컨트롤러 중계, 그리고 관련된 필수 시설과 UI/UX
// 외엔 아무 기능도 없어야 한다."
pub mod site;
// 교시: "Windows 설치의 경우, Winget 으로 패키징하라."
pub mod winget;

use alloc::format;

use wasm_direct_core::{export, result::Result, serde::BytesSerialize};
use wasm_direct_http::{HttpHandle, HttpResponse, LazyHttpHandle, offload};

use self::{
    blobs::Blobs,
    catalog::Catalog,
    consts::{
        ACCEPT, BLOBS, BROWSER, CALLBACK, CONTENT_TYPE, DOWNLOADS, INDEX,
        INSTALLATION, JSON, LOCATION, NAVIGATE, QUERY, SEE_OTHER, SEPARATOR,
        SETTINGS, WINGET,
    },
    downloads::Downloads,
    site::Site,
    winget::Winget,
};

// 교시: "Web 배포 시 static 및 public 에 해당하는 리소스는 별도의 빈 SCRATCH
// 컨테이너 이미지에 단순 ADD/COPY 로 모두 담아 Pod 에서 image volume 형태로
// 마운트해 서빙해야 한다. 코드에선 이들 파일에 대한 하드코딩을 금지한다."
// "이때 버전값은 당연하겠지만 콘솔에 하드코딩해선 안 된다."
/// Answers every request of the deployment: `/config.json` with the settings
/// of the deployment for its page, `/downloads/` with the catalog of the
/// downloads, `/downloads/<name>` with the redirection to the blob of that
/// download or, for a JSON document of the releases, with its contents,
/// `/downloads/blobs/<blob>` with that blob, `/winget/<endpoint>`
/// with the WinGet REST source of the releases, `/auth/callback` with `303`
/// to the page of the console under the query of the account management
/// system that signed the user in, browser navigation to the release root
/// with `303` to the installation view, and every other path with its
/// site; the settings file of the deployment names the asset volume, the
/// release store and the page at `/`.
#[offload(route = r"^/", arch = "CPU", protocol = "L7/http")]
async fn handle(handle: HttpHandle) -> Result<HttpResponse> {
    let config = config::load().await?;
    let path = handle.path();
    let download = path.strip_prefix(DOWNLOADS);
    if path == SETTINGS {
        let body = config.to_json_bytes().await?;
        let mut response = handle.ok().await?;
        response.append_header(CONTENT_TYPE, JSON);
        response.body(body).await
    } else if download.is_some_and(str::is_empty) {
        Catalog::new(config.assets.releases).send(handle).await
    } else if download.is_some_and(|name| !name.contains(SEPARATOR)) {
        Downloads::new(config.assets.releases).send(handle).await
    } else if path.starts_with(BLOBS) {
        Blobs::new(config.assets.releases).send(handle).await
    } else if path.starts_with(WINGET) {
        let assets = config.assets;
        Winget::new(assets.releases, assets.winget)
            .send(handle)
            .await
    } else if path == CALLBACK {
        // 교시: "(7) 사용자가 로그인에 성공하면, 기존과 같이 동작한다."
        let query = handle.query_str().unwrap_or_default();
        let location = format!("{INDEX}{QUERY}{query}");
        let mut response = handle.response(SEE_OTHER).await?;
        response.append_header(LOCATION, &location);
        response.send().await
    } else if path == INDEX
        && config.assets.document.is_empty()
        && !config.assets.installation.is_empty()
        && handle.get_header_first(BROWSER).map_or_else(
            || {
                handle.get_header_first(ACCEPT).is_some_and(|accept| {
                    accept.split(',').any(|media| media.trim() == "text/html")
                })
            },
            |mode| mode == NAVIGATE,
        )
    {
        let origin = config.console_origin.trim_end_matches(SEPARATOR);
        let location = format!("{origin}{INSTALLATION}");
        let mut response = handle.response(SEE_OTHER).await?;
        response.append_header(LOCATION, &location);
        response.append_header("cache-control", "no-store");
        response.send().await
    } else {
        Site::new(config.assets)?
            .send(
                handle,
                &config.controller_url,
                &config.release_manifest,
                &config.console_origin,
            )
            .await
    }
}
