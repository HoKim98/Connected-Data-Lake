//! The release task stages the MSIX while native resources remain owned.

use super::consts;
use crate::{Settings, driver, platform};
use alloc::{format, string::String, vec, vec::Vec};
use serde::Deserialize;
use wasm_direct_console::io;
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    futures::TryStreamExt,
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
    allow_unsigned: bool,
}

pub(super) async fn prepare(
    settings: &Settings,
    current: Option<String>,
    generation: &crate::engine::Generation,
) -> Result<(Option<String>, Option<PathBuf>)> {
    let Some(current) = current else {
        return Ok((None, None));
    };
    let (origin, _) = settings
        .config
        .release_manifest
        .rsplit_once('/')
        .ok_or(ErrorKind::InvalidInput)?;
    let url = format!("{origin}/{}", consts::PACKAGE_MANIFEST);
    // 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
    // The manifest round trip ends at its deadline, so a stalled server
    // answers the release owner and its next poll runs.
    let deadline = crate::peer::Deadline {
        at: crate::tool::now_ms()
            .await
            .saturating_add(consts::PACKAGE_MANIFEST_MS),
    };
    let response = Request {
        method: "GET",
        url: &url,
        headers: &[],
        body: &[],
    }
    .halting(&deadline)
    .await?
    .ok_or(ErrorKind::TimedOut)?;
    if response.status != 200 {
        bail!(
            ConnectionAborted,
            "package manifest returned HTTP {}",
            response.status
        );
    }
    let release: Release = serde_json::from_slice(&response.body)?;
    if release.full_name == current {
        return Ok((Some(current), None));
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
    // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로
    // 컨트롤러를 무중단 배포하라."
    // Windows can hold the downloaded package after its Add completes. The
    // staged release proceeds to activation; its download directory leaves
    // through the release owner's removal task.
    if let Err(error) = installed {
        let _ = remove(&directory).await;
        return Err(error);
    }
    Ok((Some(release.full_name), Some(directory)))
}

// 교시: "다운로드는 여전히 임시 디렉토리에서 해야 하고, 다운로드가
// 끝나면 임시 디렉토리는 폐기되어야 함은 원칙이다."
pub(super) async fn remove(directory: &PathBuf) -> Result<()> {
    let removed =
        match builtins::fs::unlink(&directory.join(consts::PACKAGE_DOWNLOAD))
            .await
        {
            Err(error) if *error.kind() == ErrorKind::NotFound => Ok(()),
            result => result,
        };
    let closed = builtins::fs::rmdir(directory).await;
    removed.and(closed)
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
// 끊기지 않게 하는 것을 포함한다."
// A deferred registration leaves each replaced version's folder in the
// WindowsApps store. The release owner keeps the resident, implementation and
// staged versions and removes every other version of this package with the
// backup and restore rights the filesystem owner enables. A removed version
// and the registered version keep no successor firewall rule. A folder whose
// program still runs, such as a handed mount driver, stays until that program
// ends; a later collection removes it.
pub(super) async fn collect(
    staged: &str,
    keep: &[&str],
    registered: Option<&str>,
) -> Result<()> {
    let folder = platform::package::Package::staged(staged)?;
    let root = PathBuf::try_from(folder.parent().ok_or(ErrorKind::NotFound)?)?;
    let (name, _) = staged.split_once('_').ok_or(ErrorKind::InvalidData)?;
    let (_, publisher) =
        staged.rsplit_once('_').ok_or(ErrorKind::InvalidData)?;
    let mut replaced = Vec::new();
    let mut listing = builtins::fs_stream::listdir(&root).await?;
    while let Some(entry) = listing.try_next().await? {
        let entry_name = entry.name().map_err(|_| ErrorKind::InvalidData)?;
        let entry_name =
            entry_name.to_str().map_err(|_| ErrorKind::InvalidData)?;
        if entry.is_dir()
            && entry_name
                .strip_prefix(name)
                .is_some_and(|version| version.starts_with('_'))
            && entry_name.ends_with(publisher)
            && !keep.contains(&entry_name)
        {
            replaced.push(entry_name.to_string());
        }
    }
    let mut result = Ok(());
    for version in replaced.iter().map(String::as_str).chain(registered) {
        result = result.and(
            wasm_direct_controller_engine::package::firewall::remove(&format!(
                "{} {version}",
                consts::FIREWALL_RULE
            )),
        );
    }
    for version in replaced {
        match remove_tree(root.join(&version)).await {
            Err(error) if *error.kind() == ErrorKind::PermissionDenied => {}
            removed => result = result.and(removed),
        }
    }
    result
}

async fn remove_tree(root: PathBuf) -> Result<()> {
    let mut pending = vec![(root, false)];
    while let Some((directory, visited)) = pending.pop() {
        if visited {
            builtins::fs::rmdir(&directory).await?;
            continue;
        }
        pending.push((directory.clone(), true));
        let mut listing = builtins::fs_stream::listdir(&directory).await?;
        while let Some(entry) = listing.try_next().await? {
            let name = entry.name().map_err(|_| ErrorKind::InvalidData)?;
            let name = name.to_str().map_err(|_| ErrorKind::InvalidData)?;
            if matches!(name, "." | "..") {
                continue;
            }
            let path = directory.join(name);
            if entry.is_dir() {
                pending.push((path, false));
            } else {
                builtins::fs::unlink(&path).await?;
            }
        }
    }
    Ok(())
}

// 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로 컨트롤러를
// 무중단 배포하라."
// A release whose resident executable differs from this process names the
// staged package's executable as the successor resident.
pub(super) async fn resident(
    settings: &Settings,
    full_name: Option<&str>,
    current: &str,
) -> Result<Option<String>> {
    let Some(full_name) = full_name else {
        return Ok(None);
    };
    let release = settings
        .config
        .drivers
        .iter()
        .find(|release| driver::matches(release, consts::RESIDENT))
        .ok_or(ErrorKind::NotFound)?;
    if release.sha256.eq_ignore_ascii_case(current) {
        return Ok(None);
    }
    let path = platform::package::Package::staged(full_name)?
        .join(consts::RESIDENT_EXECUTABLE)
        .to_string();
    if !driver::valid_hash(&io::read(&path).await?, &release.sha256) {
        bail!(
            InvalidData,
            "package resident differs from release metadata"
        );
    }
    Ok(Some(path.replace('/', "\\")))
}

// 교시: "사용자 입장에선 컨트롤러 설치 때 자동 업데이트에 동의한 것으로
// 간주하여, 사용자 입장에서 그 어떠한 창도 띄우지 않아야 한다."
// The package's manifest rules cover its registered version only. A
// successor running its staged version allows inbound traffic for its own
// program before any listener opens, so its first listen opens no window.
pub(super) async fn allow(running: &str) -> Result<()> {
    let program = crate::platform::executable().await?;
    wasm_direct_controller_engine::package::firewall::allow(
        &format!("{} {running}", consts::FIREWALL_RULE),
        &program,
    )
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
