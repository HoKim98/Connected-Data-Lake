//! The release task stages the MSIX while native resources remain owned.

use super::consts;
use crate::{Settings, driver, platform};
use alloc::{format, string::String};
use serde::Deserialize;
use wasm_direct_console::io;
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    result::Result,
};
use wasm_direct_tls::Request;

// 교시: "버전은 get.mobilex.kr 에서 공표하며, 컨트롤러는 30분 단위
// 주기로 버전을 확인해 무중단 롤아웃을 한다."
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Release {
    full_name: String,
    url: String,
    sha256: String,
    #[serde(default)]
    allow_unsigned: bool,
}

pub(super) async fn prepare(
    settings: &Settings,
    current: Option<String>,
    generation: &crate::engine::Generation,
) -> Result<Option<String>> {
    let Some(current) = current else {
        return Ok(None);
    };
    let (origin, _) = settings
        .config
        .release_manifest
        .rsplit_once('/')
        .ok_or(ErrorKind::InvalidInput)?;
    let url = format!("{origin}/{}", consts::PACKAGE_MANIFEST);
    let response = wasm_direct_tls::request(Request {
        method: "GET",
        url: &url,
        headers: &[],
        body: &[],
    })
    .await?;
    if response.status != 200 {
        bail!(
            ConnectionAborted,
            "package manifest returned HTTP {}",
            response.status
        );
    }
    let release: Release = serde_json::from_slice(&response.body)?;
    if release.full_name == current {
        return Ok(Some(current));
    }
    let response = driver::download(&release.url).await?;
    if response.status != 200 {
        bail!(
            ConnectionAborted,
            "package download returned HTTP {}",
            response.status
        );
    }
    if !driver::valid_hash(&response.body, &release.sha256) {
        bail!(InvalidData, "package bytes differ from release metadata");
    }
    let path = settings.state.join(consts::PACKAGE_DOWNLOAD);
    let path = platform::native_path(&path)?;
    io::write(&path.to_string(), &response.body).await?;
    // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱
    // 환경에서는 트레이 아이콘을 가져야 한다."
    // Windows deployment runs in this task; the same process retains every
    // live connection. The downloaded package belongs to this operation.
    let installed = generation
        .stage_package(&path.to_string(), release.allow_unsigned)
        .await;
    let removed = builtins::fs::unlink(&path).await;
    installed?;
    removed?;
    Ok(Some(release.full_name))
}
