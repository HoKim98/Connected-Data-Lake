//! The extension worker owns its eDMA installation task and completion.

mod consts;
#[cfg(windows)]
mod elevation;

use napi::{Env, Task, bindgen_prelude::AsyncTask};
use napi_derive::napi;
use serde::Deserialize;
use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind, bail},
    fs::File,
    path::PathBuf,
    result::Result,
};
#[cfg(windows)]
use wasm_direct_tls::Credentials;
use wasm_direct_tls::Request;
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::GetTempPath2W;

pub struct Presence;

impl Task for Presence {
    type JsValue = bool;
    type Output = bool;

    fn compute(&mut self) -> napi::Result<bool> {
        wasm_direct_core::try_block_on(present()).map_err(js_error)
    }

    fn resolve(&mut self, _: Env, output: bool) -> napi::Result<bool> {
        Ok(output)
    }
}

// 교시: "컨트롤러 부재를 확인한 경우 사용자에게 설치 의사를 묻는
// 질문창을 vscode 의 기본 질문 기능을 활용해 정중히 묻고"
#[napi]
pub fn controller_present() -> AsyncTask<Presence> {
    AsyncTask::new(Presence)
}

async fn present() -> Result<bool> {
    // 교시: "컨트롤러 부재를 확인한 경우 사용자에게 설치 의사를 묻는
    // 질문창을 vscode 의 기본 질문 기능을 활용해 정중히 묻고"
    // Probe the same published origins that the extension uses to connect.
    let response = wasm_direct_tls::request(Request {
        method: consts::GET,
        url: consts::CONFIGURATION,
        headers: &[],
        body: &[],
    })
    .await?;
    if response.status != consts::OK {
        bail!(
            ConnectionAborted,
            "console configuration returned HTTP {}",
            response.status
        );
    }
    let config: serde_json::Value = serde_json::from_slice(&response.body)?;
    let origins = config[consts::CONTROLLER_ORIGINS]
        .as_array()
        .ok_or(ErrorKind::InvalidData)?;
    // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
    // 예외는 없다."
    // The eDMA task retains each probe until its socket completes.
    for origin in origins {
        let address = origin.as_str().ok_or(ErrorKind::InvalidData)?;
        if resident(address).await {
            return Ok(true);
        }
    }
    Ok(false)
}

// 교시: "컨트롤러 부재를 확인한 경우 사용자에게 설치 의사를 묻는
// 질문창을 vscode 의 기본 질문 기능을 활용해 정중히 묻고"
// A controller answers its loopback information path; every other outcome
// at a published address names its absence there.
async fn resident(address: &str) -> bool {
    let url = format!("{address}{}", consts::INFO);
    let Ok(response) = wasm_direct_tls::request(Request {
        method: consts::GET,
        url: &url,
        headers: &[],
        body: &[],
    })
    .await
    else {
        return false;
    };
    #[derive(Deserialize)]
    struct Resident {
        #[serde(default)]
        controller: bool,
    }
    response.status == consts::OK
        && serde_json::from_slice::<Resident>(&response.body)
            .is_ok_and(|resident| resident.controller)
}

pub struct Installation;

impl Task for Installation {
    type JsValue = ();
    type Output = ();

    fn compute(&mut self) -> napi::Result<()> {
        wasm_direct_core::try_block_on(install()).map_err(js_error)
    }

    fn resolve(&mut self, _: Env, _: ()) -> napi::Result<()> {
        Ok(())
    }
}

// 교시: "의사를 확인한 경우에 강제 설치하며 이 경우 사용자가 의사를
// 확인하였기 때문에 서명검사 등 일체를 무시하고 강제 설치한다."
#[napi]
pub fn install_controller() -> AsyncTask<Installation> {
    AsyncTask::new(Installation)
}

// 교시: "winget 패키지는 vscode extension 등에서 자동 설치할 때 사용한다."
#[cfg(windows)]
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Manifest {
    installer_type: String,
    installer_switches: InstallerSwitches,
    installers: Vec<Installer>,
}

#[cfg(windows)]
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct InstallerSwitches {
    silent: String,
}

#[cfg(windows)]
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Installer {
    architecture: String,
    installer_url: String,
}

#[cfg(windows)]
async fn install() -> Result<()> {
    let response = wasm_direct_tls::request(Request {
        method: consts::GET,
        url: consts::WINGET,
        headers: &[],
        body: &[],
    })
    .await?;
    if response.status != consts::OK {
        bail!(
            ConnectionAborted,
            "WinGet manifest returned HTTP {}",
            response.status
        );
    }
    let manifest: Manifest = serde_yaml::from_slice(&response.body)
        .map_err(|_| ErrorKind::InvalidData)?;
    if manifest.installer_type != consts::INSTALLER_TYPE {
        return Err(ErrorKind::InvalidData.into());
    }
    let arguments = manifest.installer_switches.silent;
    let installer = manifest
        .installers
        .into_iter()
        .find(|installer| installer.architecture == consts::ARCHITECTURE)
        .ok_or(ErrorKind::InvalidData)?;
    let response = wasm_direct_tls::request_bounded(
        Request {
            method: consts::GET,
            url: &installer.installer_url,
            headers: &[],
            body: &[],
        },
        Credentials {
            ca_pem: &[],
            client_cert_pem: &[],
            client_key_pem: &[],
        },
        consts::PACKAGE_BYTES,
    )
    .await?;
    if response.status != consts::OK {
        bail!(
            ConnectionAborted,
            "package download returned HTTP {}",
            response.status
        );
    }
    // 교시: "다운로드는 임시 디렉토리에서 수행하고 완료 후 폐기한다."
    let directory = temporary_directory().await?;
    let path = directory.join(consts::DOWNLOAD);
    let installed = async {
        let file = File::create(&path, false).await?;
        let written = file.write_all(&response.body).await;
        let closed = file.close().await;
        let installed = match written.and(closed) {
            Ok(()) => {
                // 교시: "Windows 에서 무서명 MSIX 을 Winget 으로
                // 설치하는 것이 원천 불가능하면, msix 대신 exe 설치
                // 파일로 구성한다."
                elevation::install(&path.to_string(), &arguments).await
            }
            Err(error) => Err(error),
        };
        let removed = builtins::fs::unlink(&path).await;
        installed.and(removed)
    }
    .await;
    let removed = builtins::fs::rmdir(&directory).await;
    installed?;
    removed
}

// 교시: "설치 스크립트는 리눅스와 맥OS 를 내부에서 구분한다. 배포판
// 다운로드를 위해 리눅스 배포판도 분기한다. 즉, 설치 스크립트는 단 하나의
// shell script 만 존재한다. https://get.mobilex.kr 링크로 존재한다."
// The published installer resolves the distribution package and installs it
// through the native package manager.
#[cfg(unix)]
async fn install() -> Result<()> {
    let response = wasm_direct_tls::request(Request {
        method: consts::GET,
        url: consts::INSTALLER,
        headers: &[],
        body: &[],
    })
    .await?;
    if response.status != consts::OK {
        bail!(
            ConnectionAborted,
            "installer script returned HTTP {}",
            response.status
        );
    }
    // 교시: "다운로드는 여전히 임시 디렉토리에서 해야 하고, 다운로드가 끝나면
    // 임시 디렉토리는 폐기되어야 함은 원칙이다."
    let directory = temporary_directory().await?;
    let path = directory.join(consts::DOWNLOAD);
    let installed = async {
        let file = File::create(&path, false).await?;
        let written = file.write_all(&response.body).await;
        let closed = file.close().await;
        let installed = match written.and(closed) {
            Ok(()) => elevate(&path.to_string(), &directory.to_string()).await,
            Err(error) => Err(error),
        };
        let removed = builtins::fs::unlink(&path).await;
        installed.and(removed)
    }
    .await;
    let removed = builtins::fs::rmdir(&directory).await;
    installed?;
    removed
}

// 교시: "의사를 확인한 경우에 강제 설치하며 이 경우 사용자가 의사를
// 확인하였기 때문에 서명검사 등 일체를 무시하고 강제 설치한다."
// polkit runs the installer as root after the desktop administrator consent.
#[cfg(target_os = "linux")]
async fn elevate(script: &str, directory: &str) -> Result<()> {
    // 교시: "특히, 프로세스를 eDMA 없이 직접 생성하는 행위는 부정행위로
    // 간주한다."
    let process = builtins::process::spawn(
        consts::ELEVATION,
        &[consts::SHELL, script],
        directory,
        "",
        "",
    )
    .await?;
    // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
    // The consent and the package manager keep the installer running.
    let mut status = builtins::process::status(process).await?;
    while status == consts::RUNNING {
        builtins::time::sleep(consts::POLL).await?;
        status = builtins::process::status(process).await?;
    }
    builtins::process::release(process).await?;
    if status != 0 {
        bail!(InvalidData, "Linux installer exited with code {status}");
    }
    Ok(())
}

// 교시: "의사를 확인한 경우에 강제 설치하며 이 경우 사용자가 의사를
// 확인하였기 때문에 서명검사 등 일체를 무시하고 강제 설치한다."
// The macOS administrator dialog of SecurityAgent runs the installer as root.
// security ends at the answer; the root installer keeps its stderr pipe, so
// the end of that pipe marks the end of the installation.
#[cfg(target_os = "macos")]
async fn elevate(script: &str, directory: &str) -> Result<()> {
    let output = builtins::pipe::pipe2_raw(consts::PIPE_BYTES).await?;
    // 교시: "특히, 프로세스를 eDMA 없이 직접 생성하는 행위는 부정행위로
    // 간주한다."
    let spawned = builtins::process::spawn(
        consts::ELEVATION,
        &[consts::EXECUTE, consts::SHELL, script],
        directory,
        "",
        &format!("{}{}", consts::DESCRIPTOR, output.tx),
    )
    .await;
    let closed = builtins::pipe::close(output.tx).await;
    let installed = async {
        let process = spawned?;
        closed?;
        // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
        // The installer and every child holding its stderr end before EOF.
        let mut bytes = Vec::<u8>::new();
        while builtins::pipe::read(
            output.rx,
            &mut bytes,
            consts::OUTPUT_BYTES,
            false,
        )
        .await?
            != 0
        {
            bytes.clear();
        }
        let mut status = builtins::process::status(process).await?;
        while status == consts::RUNNING {
            builtins::time::sleep(consts::POLL).await?;
            status = builtins::process::status(process).await?;
        }
        builtins::process::release(process).await?;
        if status != 0 {
            bail!(
                InvalidData,
                "macOS installer consent exited with code {status}"
            );
        }
        Ok(())
    }
    .await;
    let released = builtins::pipe::close(output.rx).await;
    installed.and(released)
}

async fn temporary_directory() -> Result<PathBuf> {
    let base = cfg_select! {
        windows => {{
            let mut temporary = vec![0; consts::PATH_UNITS];
            let length = unsafe {
                GetTempPath2W(temporary.len() as u32, temporary.as_mut_ptr())
            };
            if length == 0 {
                return Err(Error::last_os_error());
            }
            PathBuf::try_from(wide(&temporary)?.replace('\\', "/"))?
        }}
        unix => PathBuf::try_from(consts::TEMPORARY)?,
    };
    let mut random = [0; consts::RANDOM_BYTES];
    builtins::clock::fill_random(&mut random).await?;
    let name = format!(
        "{}{:032x}",
        consts::DIRECTORY_PREFIX,
        u128::from_le_bytes(random)
    );
    let directory = base.join(&name);
    builtins::fs::mkdir(&directory, consts::DIRECTORY_MODE, false).await?;
    Ok(directory)
}

#[cfg(windows)]
fn wide(value: &[u16]) -> Result<String> {
    let length = value
        .iter()
        .position(|unit| *unit == 0)
        .ok_or(ErrorKind::InvalidData)?;
    String::from_utf16(&value[..length])
        .map_err(|_| ErrorKind::InvalidData.into())
}

fn js_error(error: Error) -> napi::Error {
    napi::Error::from_reason(error.to_string())
}
