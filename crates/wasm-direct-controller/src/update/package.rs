//! The release task stages the MSIX while native resources remain owned.

use super::consts;
use crate::{Settings, driver, platform};
use alloc::{format, string::String};
use serde::Deserialize;
use wasm_direct_console::io;
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    path::PathBuf,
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
    // 교시: "다운로드는 여전히 임시 디렉토리에서 해야 하고, 다운로드가
    // 끝나면 임시 디렉토리는 폐기되어야 함은 원칙이다."
    let root = settings
        .environment
        .temporary
        .as_deref()
        .ok_or(ErrorKind::NotFound)?;
    let mut id = [0; consts::PACKAGE_TEMP_ID_BYTES];
    builtins::clock::fill_random(&mut id).await?;
    let directory = PathBuf::try_from(root.replace('\\', "/"))?.join(&format!(
        "{}{}",
        consts::PACKAGE_TEMP_PREFIX,
        wasm_direct_fs::hex(&id)
    ));
    builtins::fs::mkdir(&directory, consts::PACKAGE_TEMP_MODE, false).await?;
    let path = directory.join(consts::PACKAGE_DOWNLOAD);
    let installed: Result<()> = async {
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
        io::write(&path.to_string(), &response.body).await?;
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
        // 끊기지 않게 하는 것을 포함한다."
        generation
            .stage_package(&path.to_string(), release.allow_unsigned)
            .await
    }
    .await;
    let removed = match builtins::fs::unlink(&path).await {
        Err(error) if *error.kind() == ErrorKind::NotFound => Ok(()),
        result => result,
    };
    let closed = builtins::fs::rmdir(&directory).await;
    installed.and(removed).and(closed)?;
    Ok(Some(release.full_name))
}

// 교시: "데이터 공간에는 최대 1개까지의 dll 이 존재할 수 있고, 이 파일은
// 데이터 공간 용량 제한에서 제외한다."
// Load the installed package's library directly. Each generation retains its
// Windows mapping through its final call without another app-data copy.
pub(super) async fn engine(full_name: &str, expected: &str) -> Result<String> {
    let path = platform::package::Package::staged(full_name)?
        .join(consts::ENGINE_LIBRARY)
        .to_string();
    if !driver::valid_hash(&io::read(&path).await?, expected) {
        bail!(InvalidData, "package engine differs from release metadata");
    }
    Ok(path)
}
