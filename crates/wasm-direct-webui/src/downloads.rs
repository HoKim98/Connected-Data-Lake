//! Package names redirect to immutable image-volume content.
//!
//! 교시: "HTTP 307 로 https://get.mobilex.kr/downloads/blobs/<sha256sum>.blob
//! 를 실제로 다운로드하게 하고, 사용자 입장에서의 파일명은
//! wasm-direct-installer-windows-11-x86_64.winget 처럼 downloads/ 뒤의
//! 파일명을 그대로 사용하게 한다. deb 등 나머지 OS 패키지도 동일하게 한다."

use alloc::{format, vec::Vec};
use wasm_direct_console::{Config, config::safe_component};
use wasm_direct_core::{error::ErrorKind, result::Result};
use wasm_direct_fs::Filesystem;
use wasm_direct_http::{HttpHandle, HttpResponse};

use crate::{assets, consts};

pub(super) async fn respond(
    handle: HttpHandle,
    config: &'static Config,
    path: &str,
    head: bool,
) -> Result<HttpResponse> {
    let name = path
        .strip_prefix(consts::DOWNLOAD_PREFIX)
        .ok_or(ErrorKind::InvalidInput)?;
    let blob = name.strip_prefix(consts::DOWNLOAD_BLOBS);
    let key = if let Some(blob) = blob {
        blob.strip_suffix(consts::DOWNLOAD_BLOB_SUFFIX)
            .filter(|value| {
                value.len() == consts::DOWNLOAD_DIGEST_LENGTH
                    && value.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
            .ok_or(ErrorKind::InvalidInput)?
    } else if safe_component(name) {
        name
    } else {
        return Err(ErrorKind::InvalidInput.into());
    };
    let filesystem = Filesystem::new(&config.assets.releases);
    let catalog = filesystem.read(consts::DOWNLOAD_CATALOG).await?;
    let catalog =
        core::str::from_utf8(&catalog).map_err(|_| ErrorKind::InvalidData)?;
    let package = catalog.lines().find_map(|line| {
        let columns: Vec<_> = line.split('\t').collect();
        if columns.len() != consts::DOWNLOAD_COLUMNS {
            return None;
        }
        let digest = columns[consts::DOWNLOAD_DIGEST_COLUMN];
        let filename = columns[consts::DOWNLOAD_FILENAME_COLUMN];
        let matched = if blob.is_some() { digest } else { filename };
        (matched == key).then_some((digest, filename))
    });
    if let (None, Some((digest, _))) = (blob, package) {
        let origin = config
            .release_manifest
            .split('/')
            .take(3)
            .collect::<Vec<_>>()
            .join("/");
        let location = format!(
            "{origin}{}{}{digest}{}",
            consts::DOWNLOAD_PREFIX,
            consts::DOWNLOAD_BLOBS,
            consts::DOWNLOAD_BLOB_SUFFIX,
        );
        let mut response = handle.response(consts::DOWNLOAD_REDIRECT).await?;
        response.append_header("Location", &location);
        response.append_header("Access-Control-Allow-Origin", "*");
        response.append_header("Access-Control-Expose-Headers", "Location");
        response.append_header("Cache-Control", "no-cache");
        response.set_content_length(0);
        return response.send().await;
    }
    let filename = if blob.is_some() {
        package.ok_or(ErrorKind::NotFound)?.1
    } else {
        name
    };
    let bytes = filesystem.read(&format!("downloads/{name}")).await?;
    let mut response = handle.ok().await?;
    response.append_header("Content-Type", assets::kind(filename));
    response.append_header("X-Content-Type-Options", "nosniff");
    response.append_header("Access-Control-Allow-Origin", "*");
    response.append_header(
        "Access-Control-Expose-Headers",
        "Content-Disposition, ETag",
    );
    if let Some((digest, _)) = package {
        response.append_header(
            "Content-Disposition",
            &format!("attachment; filename=\"{filename}\""),
        );
        response.append_header("ETag", &format!("\"{digest}\""));
        response.append_header("Cache-Control", "public, immutable");
    } else {
        response.append_header("Cache-Control", "no-cache");
    }
    response.set_content_length(bytes.len() as u64);
    if head {
        response.send().await
    } else {
        response.body(&bytes).await
    }
}
