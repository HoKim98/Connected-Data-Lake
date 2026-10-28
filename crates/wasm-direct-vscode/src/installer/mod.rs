//! The extension worker owns its eDMA installation task and completion.

mod consts;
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
use wasm_direct_tls::{Credentials, Request};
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
    let mut failure = None;
    for origin in origins {
        let address = origin.as_str().ok_or(ErrorKind::InvalidData)?;
        let result = resident(address).await;
        // 교시: "컨트롤러 부재를 확인한 경우 사용자에게 설치 의사를 묻는
        // 질문창을 vscode 의 기본 질문 기능을 활용해 정중히 묻고"
        // A failed probe must not hide a controller at the next address or
        // turn an uncertain result into an installation prompt.
        match result {
            Ok(true) => return Ok(true),
            Ok(false) => {},
            Err(error) if failure.is_none() => failure = Some(error),
            Err(_) => {},
        }
    }
    if let Some(error) = failure {
        return Err(error);
    }
    Ok(false)
}

async fn resident(address: &str) -> Result<bool> {
    let url = format!("{address}{}", consts::INFO);
    let response = match wasm_direct_tls::request(Request {
        method: consts::GET,
        url: &url,
        headers: &[],
        body: &[],
    })
    .await
    {
        Ok(response) => response,
        Err(error) if *error.kind() == ErrorKind::ConnectionRefused => {
            return Ok(false);
        }
        Err(error) => return Err(error),
    };
    // 교시: "컨트롤러 부재를 확인한 경우 사용자에게 설치 의사를
    // 묻는 질문창을 vscode 의 기본 질문 기능을 활용해 정중히 묻고"
    if response.status != consts::OK {
        return Ok(false);
    }
    #[derive(Deserialize)]
    struct Resident {
        #[serde(default)]
        controller: bool,
    }
    Ok(serde_json::from_slice::<Resident>(&response.body)
        .is_ok_and(|resident| resident.controller))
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
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Manifest {
    installer_type: String,
    installer_switches: InstallerSwitches,
    installers: Vec<Installer>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct InstallerSwitches {
    silent: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Installer {
    architecture: String,
    installer_url: String,
}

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

async fn temporary_directory() -> Result<PathBuf> {
    let mut temporary = vec![0; consts::PATH_UNITS];
    let length = unsafe {
        GetTempPath2W(temporary.len() as u32, temporary.as_mut_ptr())
    };
    if length == 0 {
        return Err(Error::last_os_error());
    }
    let base = PathBuf::try_from(wide(&temporary)?.replace('\\', "/"))?;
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
