//! Console resources loaded from the immutable image volume through eDMA.
use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use spin::Mutex;
use wasm_direct_console::{Config, control, io};
use wasm_direct_core::{error::ErrorKind, result::Result};
use wasm_direct_http::{HttpHandle, HttpMethod, HttpResponse};

// 교시: "코드에선 이들 파일에 대한 하드코딩을 금지한다."
struct Content {
    bytes: Vec<u8>,
    tag: String,
}

static CONTENT: Mutex<BTreeMap<String, Arc<Content>>> =
    Mutex::new(BTreeMap::new());

async fn load(config: &Config, path: &str) -> Result<Arc<Content>> {
    let relative = path.strip_prefix('/').ok_or(ErrorKind::InvalidInput)?;
    if relative.split('/').any(|part| {
        part.is_empty()
            || part == "."
            || part == ".."
            || part.contains(['\\', '\0'])
    }) {
        return Err(ErrorKind::InvalidInput.into());
    }
    let path =
        format!("{}/{relative}", config.assets.root.trim_end_matches('/'));
    if let Some(content) = CONTENT.lock().get(&path).cloned() {
        return Ok(content);
    }
    // 교시: "Web 배포 시 static 및 public 에 해당하는 리소스는 별도의 빈
    // SCRATCH 컨테이너 이미지에 단순 ADD/COPY 로 모두 담아 Pod 에서 image
    // volume 형태로 마운트해 서빙해야 한다."
    let bytes = io::read(&path).await?;
    let tag = format!("\"{}\"", control::digest(&bytes));
    let content = Arc::new(Content { bytes, tag });
    Ok(CONTENT.lock().entry(path).or_insert(content).clone())
}

pub(super) fn kind(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "html" => "text/html; charset=utf-8",
        "json" | "map" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "gif" => "image/gif",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "ttf" => "font/ttf",
        "wasm" => "application/wasm",
        "sh" | "tsv" | "txt" | "LICENSE" | "SOURCE" => {
            "text/plain; charset=utf-8"
        }
        _ => "application/octet-stream",
    }
}

pub(super) async fn respond(
    handle: HttpHandle,
    config: &Config,
) -> Result<HttpResponse> {
    let path = handle.path().to_string();
    respond_at(handle, config, &path).await
}

// 교시: "코드에선 이들 파일에 대한 하드코딩을 금지한다."
pub(super) async fn respond_at(
    handle: HttpHandle,
    config: &Config,
    path: &str,
) -> Result<HttpResponse> {
    let head = matches!(handle.method(), HttpMethod::HEAD);
    let content = load(config, path).await?;
    let tag = content.tag.as_str();
    let unchanged = handle.headers().into_iter().any(|header| {
        header.name.eq_ignore_ascii_case("If-None-Match")
            && core::str::from_utf8(header.value)
                .is_ok_and(|value| matches(value, tag))
    });
    let mut response =
        handle.response(if unchanged { 304 } else { 200 }).await?;
    response.append_header("ETag", tag);
    response.append_header("Cache-Control", "public, no-cache");
    response.set_content_length(content.bytes.len() as u64);
    if unchanged {
        return response.send().await;
    }
    response.append_header("Content-Type", kind(path));
    response.append_header("X-Content-Type-Options", "nosniff");
    response.append_header("Referrer-Policy", "no-referrer");
    if head {
        response.send().await
    } else {
        response.body(content.bytes.as_slice()).await
    }
}

fn matches(value: &str, tag: &str) -> bool {
    value.trim_ascii() == "*"
        || value.split(',').any(|candidate| {
            let candidate = candidate.trim_ascii();
            candidate.strip_prefix("W/").unwrap_or(candidate) == tag
        })
}

pub(super) async fn text(config: &Config, path: &str) -> Result<String> {
    let content = load(config, path).await?;
    Ok(core::str::from_utf8(&content.bytes)?.to_string())
}
