//! Download and publish pinned driver releases before launching a mount.
mod consts;
#[cfg(windows)]
mod windows;
use crate::{Settings, platform::native_path, tool::Job};
use alloc::{
    format,
    string::{String, ToString},
};
use core::time::Duration;
use sha2::{Digest, Sha256};
use wasm_direct_console::{config::Driver, io};
use wasm_direct_core::{
    error::{ErrorKind, bail},
    path::PathBuf,
    result::Result,
};
use wasm_direct_tls::Request;

pub fn matches(driver: &Driver, kind: &str) -> bool {
    driver.kind == kind
        && driver.platform == crate::platform::OS
        && driver.arch == crate::platform::ARCH
}

pub fn valid_hash(bytes: &[u8], expected: &str) -> bool {
    let hash = Sha256::digest(bytes);
    let actual = hash.iter().fold(String::new(), |mut out, byte| {
        use core::fmt::Write;
        let _ = write!(out, "{byte:02x}");
        out
    });
    actual.eq_ignore_ascii_case(expected)
}

// 교시: "버전은 get.mobilex.kr 에서 공표하며, 컨트롤러는 30분 단위
// 주기로 버전을 확인해 무중단 롤아웃을 한다. 이때 버전값은
// 당연하겠지만 콘솔에 하드코딩해선 안 된다."
pub async fn refresh(settings: &Settings) -> Result<Settings> {
    // 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
    // The manifest round trip ends at its deadline, so a stalled server
    // answers the release owner and its next poll runs.
    let deadline = crate::peer::Deadline {
        at: crate::tool::now_ms()
            .await
            .saturating_add(consts::MANIFEST_MS),
    };
    let response = Request {
        method: "GET",
        url: &settings.config.release_manifest,
        headers: &[],
        body: &[],
    }
    .halting(&deadline)
    .await?
    .ok_or(ErrorKind::TimedOut)?;
    if response.status != 200 {
        bail!(
            ConnectionAborted,
            "release manifest returned HTTP {}",
            response.status
        );
    }
    let mut updated = settings.clone();
    updated.config.drivers = serde_json::from_slice(&response.body)?;
    updated.config.validate()?;
    Ok(updated)
}

pub async fn ensure(settings: &Settings, kind: &str) -> Result<PathBuf> {
    materialize(settings, kind, true).await
}

// 교시: "설치 중에는 인터넷에 접근하는 일이 없어야 한다."
pub(crate) async fn bundled(
    settings: &Settings,
    kind: &str,
) -> Result<PathBuf> {
    materialize(settings, kind, false).await
}

async fn materialize(
    settings: &Settings,
    kind: &str,
    network: bool,
) -> Result<PathBuf> {
    let driver = settings
        .config
        .drivers
        .iter()
        .find(|driver| matches(driver, kind))
        .ok_or(ErrorKind::NotFound)?;
    let extension = if driver.format == "msi" {
        ".msi"
    } else if driver.format == "dll" {
        ".dll"
    } else if cfg!(windows) {
        ".exe"
    } else {
        ""
    };
    let filename = format!("{}{extension}", driver.kind);
    let bundled = settings
        .config
        .controller_installation
        .as_ref()
        .map(|installation| PathBuf::try_from(installation.bin.as_str()))
        .transpose()?
        .map(|bin| bin.join(&filename));
    let bundled = match bundled {
        Some(path) => match io::read(&path).await {
            Ok(bytes) if valid_hash(&bytes, &driver.sha256) => Some(path),
            Ok(_) => None,
            Err(error) if *error.kind() == ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        },
        None => None,
    };
    let present = bundled.is_some();
    // 교시: "최초 설치 이후에는 반드시 자동 업데이트를 통해 업데이트해야만
    // 한다." One content identity gives each loaded module its own path.
    let path = bundled.unwrap_or_else(|| {
        settings
            .state
            .join("runtime")
            .join("drivers")
            .join(&driver.kind)
            .join(&driver.sha256)
            .join(&filename)
    });
    // Installed bytes are their only local copy. Reading a bundled release
    // must not insert another object or append filesystem statistics.
    let present = present
        || io::read(&path)
            .await
            .ok()
            .is_some_and(|bytes| valid_hash(&bytes, &driver.sha256));
    if !present {
        if !network {
            return Err(ErrorKind::NotFound.into());
        }
        let response = download(&driver.url).await?;
        if response.status != 200 {
            bail!(InvalidData, "driver download rejected");
        }
        if !valid_hash(&response.body, &driver.sha256) {
            bail!(InvalidData, "driver SHA-256 differs from release metadata");
        }
        let directory = path.parent().ok_or(ErrorKind::InvalidData)?;
        wasm_direct_core::builtins::fs::mkdir(
            &native_path(directory)?,
            0o700,
            true,
        )
        .await?;
        io::write(&path, &response.body).await?;
        // 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그
        // 파일밖에 없어야 한다."
        #[cfg(target_os = "linux")]
        if let Err(error) = retire(&path, &filename).await {
            wasm_direct_core::tracing::warn!(
                "driver store {}: {error}",
                driver.kind
            );
        }
    }
    #[cfg(unix)]
    executable(settings, &path).await?;
    // 교시: "사용자 입장에서 그 어떠한 창도 띄우지 않아야 한다."
    // macOS binds Screen Recording, Accessibility and Full Disk Access to
    // the installed executable path, so a release of an installed executable
    // takes that path and the resident keeps every grant.
    // 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그
    // 파일밖에 없어야 한다." A Linux release takes its installed path the
    // same way, so the state directory keeps zero driver copies.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(installed) = settings
        .config
        .controller_installation
        .as_ref()
        .map(|installation| PathBuf::try_from(installation.bin.as_str()))
        .transpose()?
        .map(|bin| bin.join(&filename))
        && installed != path
        && wasm_direct_core::builtins::fs::statx(&native_path(&installed)?)
            .await
            .is_ok()
    {
        wasm_direct_core::builtins::fs::rename(
            &native_path(&path)?,
            &native_path(&installed)?,
        )
        .await?;
        // The release directory leaves with its one file.
        if let Some(directory) = path.parent()
            && let Err(error) =
                wasm_direct_core::builtins::fs::rmdir(&native_path(directory)?)
                    .await
        {
            wasm_direct_core::tracing::warn!(
                "driver store {}: {error}",
                driver.kind
            );
        }
        return Ok(installed);
    }
    if driver.format == "msi" {
        if !cfg!(windows) {
            bail!(InvalidInput, "MSI release does not match this platform");
        }
        #[cfg(windows)]
        if windows::installed(&path)? {
            return Ok(path);
        }
        {
            let package = path.to_string();
            #[cfg(windows)]
            if kind == "winspd" {
                windows::publisher(&package)?;
            }
            // CephFS needs the client and runtime, without the RBD kernel
            // driver's separate installation and reboot requirements.
            let features = if kind == "ceph-client" {
                "ADDLOCAL=CephCLI,VC142Redist"
            } else if matches!(kind, "winfsp" | "winspd") {
                // 교시: "내가 명시한 기능들만 최소한의 깔끔하고 우아하고
                // 정렬된 디자인으로 구현한다."
                "ADDLOCAL=F.Main,F.User"
            } else {
                "ADDLOCAL=ALL"
            };
            // 교시: "컨트롤러도 마찬가지로 내 화면에 터미널 따위를 띄우는
            // 일이 없게 하라." The installed resident already holds its
            // administrator token; its hidden worker keeps that same token.
            let exit = settings
                .tools()
                .run(
                    Job::new(
                        "msiexec",
                        &["/i", &package, "/qn", "/norestart", features],
                    ),
                    Duration::from_secs(180),
                )
                .await;
            if !matches!(exit.code, 0 | 3010) {
                bail!(Other, "driver installer: {}", exit.reason());
            }
        }
    }
    Ok(path)
}

// 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그 파일밖에
// 없어야 한다."
// A new release of a kind takes the place of its earlier versions in the
// driver store. The version this resident runs from stays with it, and each
// earlier version leaves with its one file.
#[cfg(target_os = "linux")]
async fn retire(path: &PathBuf, filename: &str) -> Result<()> {
    let version =
        PathBuf::try_from(path.parent().ok_or(ErrorKind::InvalidData)?)?;
    let kind =
        PathBuf::try_from(version.parent().ok_or(ErrorKind::InvalidData)?)?;
    let running = PathBuf::try_from(crate::platform::executable().await?)?;
    for entry in polylogy_probe::sysfs::list(&kind).await? {
        let directory = kind.join(&entry.name);
        if directory == version || running.parent() == Some(&**directory) {
            continue;
        }
        match wasm_direct_core::builtins::fs::unlink(&directory.join(filename))
            .await
        {
            Err(error) if *error.kind() != ErrorKind::NotFound => {
                return Err(error);
            }
            _ => {}
        }
        wasm_direct_core::builtins::fs::rmdir(&directory).await?;
    }
    Ok(())
}

#[cfg(unix)]
async fn executable(settings: &Settings, path: &str) -> Result<()> {
    let metadata =
        wasm_direct_core::builtins::fs::statx(&native_path(path)?).await?;
    if metadata.mode & consts::EXECUTABLE_BIT != 0 {
        return Ok(());
    }
    crate::platform::owner_permissions(settings, path).await
}

// 교시: "최초 설치 이후에는 반드시 자동 업데이트를 통해 업데이트해야만
// 한다." The same eDMA transfer supplies native drivers and the MSIX.
pub(crate) async fn download(url: &str) -> Result<wasm_direct_tls::Response> {
    let mut url = url.to_string();
    // 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
    // Every redirect of one download ends at one deadline, so a stalled
    // transfer answers the release owner and its next poll runs.
    let deadline = crate::peer::Deadline {
        at: crate::tool::now_ms()
            .await
            .saturating_add(consts::DOWNLOAD_MS),
    };
    for _ in 0..consts::REDIRECTS {
        if !url.starts_with("https://")
            || url.bytes().any(|byte| byte <= 32 || byte == 127)
        {
            bail!(InvalidInput, "driver download requires HTTPS");
        }
        let response = Request {
            method: "GET",
            url: &url,
            headers: &[],
            body: &[],
        }
        .halting_bounded_with_credentials(
            &wasm_direct_tls::Credentials {
                ca_pem: &[],
                client_cert_pem: &[],
                client_key_pem: &[],
            },
            &deadline,
            consts::RELEASE_BYTES,
        )
        .await?
        .ok_or(ErrorKind::TimedOut)?;
        if !matches!(response.status, 301 | 302 | 303 | 307 | 308) {
            return Ok(response);
        }
        let location = response
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("location"))
            .map(|(_, value)| value)
            .ok_or(ErrorKind::InvalidData)?;
        url = if location.starts_with("https://") {
            location.clone()
        } else if location.starts_with("//") {
            format!("https:{location}")
        } else if location.starts_with('/') {
            format!(
                "https://{}{}",
                url[8..].split('/').next().ok_or(ErrorKind::InvalidData)?,
                location
            )
        } else {
            bail!(
                InvalidData,
                "driver redirect requires an absolute HTTPS target"
            );
        };
    }
    bail!(InvalidData, "driver download exceeded its redirect limit")
}

pub async fn program(settings: &Settings, kind: &str) -> Result<String> {
    if settings
        .config
        .drivers
        .iter()
        .any(|driver| matches(driver, kind) && driver.format == "binary")
    {
        return Ok(ensure(settings, kind).await?.to_string());
    }
    if let Ok(executable) = crate::platform::executable().await
        && let Some((directory, _)) = executable.rsplit_once(|character| {
            character == '/'
                || cfg_select! {
                    windows => character == '\\',
                    _ => false,
                }
        })
    {
        let filename = format!(
            "{kind}{}",
            cfg_select! { windows => ".exe", _ => "" },
        );
        let candidate = format!("{directory}/{filename}");
        if crate::tool::file(&candidate).await {
            return Ok(candidate);
        }
    }
    #[cfg(windows)]
    if kind == "ceph-dokan" {
        for root in [
            settings.environment.program_files.as_deref(),
            settings.environment.program_files_x86.as_deref(),
        ] {
            if let Some(root) = root {
                let candidate = format!("{root}/Ceph/bin/ceph-dokan.exe");
                if crate::tool::file(&candidate).await {
                    return Ok(candidate);
                }
            }
        }
    }
    settings
        .tools()
        .resolve(kind)
        .await
        .ok_or_else(|| ErrorKind::NotFound.into())
}
