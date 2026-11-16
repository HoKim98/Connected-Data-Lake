//! Package names redirect to immutable image-volume content.
//!
//! 교시: "HTTP 307 로 https://get.mobilex.kr/downloads/blobs/<sha256sum>.blob
//! 를 실제로 다운로드하게 하고, 사용자 입장에서의 파일명은
//! wasm-direct-installer-windows-11-x86_64.winget 처럼 downloads/ 뒤의
//! 파일명을 그대로 사용하게 한다. deb 등 나머지 OS 패키지도 동일하게 한다."

use alloc::{format, vec::Vec};
use wasm_direct_console::config::Config;
use wasm_direct_core::{
    error::ErrorKind, primitive::U64Primitive, result::Result,
};
use wasm_direct_fs::{filesystem::Filesystem, name::Name};
use wasm_direct_http::{HttpHandle, HttpResponse};

use crate::{assets, consts};

// 교시: "초기화 버튼을 눌러 설정과 로그를 사용자가 직접 삭제할 수
// 있어야 하고"
// Windows package deployment reads the public MSIX through HTTP byte ranges.
fn byte_range(value: &str, length: usize) -> Option<(usize, usize)> {
    let value = value
        .trim_ascii()
        .strip_prefix(consts::DOWNLOAD_BYTE_PREFIX)?;
    let (start, end) = value.split_once('-')?;
    if length == 0 {
        return None;
    }
    if start.is_empty() {
        let count = end.parse::<usize>().ok()?;
        if count == 0 {
            return None;
        }
        let start = length.saturating_sub(count);
        return Some((start, length));
    }
    let start = start.parse::<usize>().ok()?;
    let end = if end.is_empty() {
        length
    } else {
        let last = end.parse::<usize>().ok()?;
        if last >= length - 1 { length } else { last + 1 }
    };
    if start < end {
        Some((start, end))
    } else {
        None
    }
}

pub(super) async fn respond(
    handle: HttpHandle,
    config: &Config,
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
    } else if Name::new(name)?.segments().count() == 1 {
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
    let tag = package.map(|(digest, _)| format!("\"{digest}\""));
    let matches = handle.headers().into_iter().all(|header| {
        !header.name.eq_ignore_ascii_case(consts::DOWNLOAD_IF_RANGE)
            || tag
                .as_deref()
                .is_some_and(|tag| header.value == tag.as_bytes())
    });
    let requested = if head || !matches {
        None
    } else {
        handle.headers().into_iter().find_map(|header| {
            header
                .name
                .eq_ignore_ascii_case(consts::DOWNLOAD_RANGE)
                .then(|| core::str::from_utf8(header.value).ok())
                .flatten()
        })
    };
    let selected = requested.and_then(|value| byte_range(value, bytes.len()));
    if requested.is_some() && selected.is_none() {
        let mut response = handle
            .response(consts::DOWNLOAD_RANGE_UNSATISFIABLE)
            .await?;
        response.append_header(
            consts::DOWNLOAD_CONTENT_RANGE,
            &format!("{} */{}", consts::DOWNLOAD_BYTE_UNIT, bytes.len()),
        );
        response.append_header("Access-Control-Allow-Origin", "*");
        response.append_header(
            "Access-Control-Expose-Headers",
            consts::DOWNLOAD_EXPOSE,
        );
        response.set_content_length(0);
        return response.send().await;
    }
    let (start, end, partial) = match selected {
        Some((start, end)) => (start, end, true),
        None => (0, bytes.len(), false),
    };
    let mut response = if partial {
        handle.response(consts::DOWNLOAD_PARTIAL).await?
    } else {
        handle.ok().await?
    };
    response.append_header(
        consts::DOWNLOAD_ACCEPT_RANGES,
        consts::DOWNLOAD_BYTE_UNIT,
    );
    if partial {
        response.append_header(
            consts::DOWNLOAD_CONTENT_RANGE,
            &format!(
                "{} {}-{}/{}",
                consts::DOWNLOAD_BYTE_UNIT,
                start,
                end - 1,
                bytes.len()
            ),
        );
    }
    response.append_header("Content-Type", assets::kind(filename));
    response.append_header("X-Content-Type-Options", "nosniff");
    response.append_header("Access-Control-Allow-Origin", "*");
    response.append_header(
        "Access-Control-Expose-Headers",
        consts::DOWNLOAD_EXPOSE,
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
    response.set_content_length((end - start).to_u64());
    if head {
        response.send().await
    } else {
        response.body(&bytes[start..end]).await
    }
}
