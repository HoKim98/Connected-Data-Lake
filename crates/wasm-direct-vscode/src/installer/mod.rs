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
use wasm_direct_http::HttpClient;
use wasm_direct_tls::{Credentials, Request};
use windows_sys::Win32::{
    Foundation::ERROR_SUCCESS,
    Storage::{
        FileSystem::GetTempPath2W,
        Packaging::Appx::PackageFamilyNameFromFullName,
    },
    System::SystemInformation::GetWindowsDirectoryW,
};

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
    for address in consts::ADDRESSES {
        if resident(address).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

async fn resident(address: core::net::SocketAddr) -> Result<bool> {
    let mut client = match HttpClient::connect(address).await {
        Ok(client) => client,
        Err(error) if *error.kind() == ErrorKind::ConnectionRefused => {
            return Ok(false);
        }
        Err(error) => return Err(error),
    };
    let answer: Result<bool> = async {
        let host = address.to_string();
        let mut request = client.get(consts::INFO);
        request.header(consts::HOST, &host)?;
        let response = request.send().await?.response().await?;
        if response.status() != consts::OK {
            bail!(
                InvalidData,
                "controller returned HTTP {}",
                response.status()
            );
        }
        #[derive(Deserialize)]
        struct Resident {
            controller: bool,
        }
        let resident: Resident =
            serde_json::from_slice(&response.body().await?)?;
        Ok(resident.controller)
    }
    .await;
    let closed = client.close().await;
    let present = answer?;
    closed?;
    Ok(present)
}

pub struct Installation {
    executable: String,
}

impl Task for Installation {
    type JsValue = ();
    type Output = ();

    fn compute(&mut self) -> napi::Result<()> {
        wasm_direct_core::try_block_on(install(&self.executable))
            .map_err(js_error)
    }

    fn resolve(&mut self, _: Env, _: ()) -> napi::Result<()> {
        Ok(())
    }
}

// 교시: "의사를 확인한 경우에 강제 설치하며 이 경우 사용자가 의사를
// 확인하였기 때문에 서명검사 등 일체를 무시하고 강제 설치한다."
#[napi]
pub fn install_controller(executable: String) -> AsyncTask<Installation> {
    AsyncTask::new(Installation { executable })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Release {
    full_name: String,
}

// 교시: "winget 패키지는 vscode extension 등에서 자동 설치할 때 사용한다."
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Manifest {
    installer_type: String,
    installers: Vec<Installer>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Installer {
    architecture: String,
    installer_url: String,
}

async fn install(executable: &str) -> Result<()> {
    let resident = present().await?;
    let response = wasm_direct_tls::request(Request {
        method: consts::GET,
        url: consts::RELEASE,
        headers: &[],
        body: &[],
    })
    .await?;
    if response.status != consts::OK {
        bail!(
            ConnectionAborted,
            "package manifest returned HTTP {}",
            response.status
        );
    }
    let release: Release = serde_json::from_slice(&response.body)?;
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
                // Download preparation has finished; Windows deploys local
                // bytes.
                elevation::install(executable, &path.to_string(), resident)
                    .await
            }
            Err(error) => Err(error),
        };
        let removed = builtins::fs::unlink(&path).await;
        installed.and(removed)
    }
    .await;
    let removed = builtins::fs::rmdir(&directory).await;
    installed?;
    removed?;
    if resident {
        Ok(())
    } else {
        activate(&release.full_name).await
    }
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

// 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며,
// 예외는 없다."
async fn activate(full_name: &str) -> Result<()> {
    let name: Vec<u16> = full_name.encode_utf16().chain(Some(0)).collect();
    let mut family = vec![0; consts::PATH_UNITS];
    let mut length =
        u32::try_from(family.len()).map_err(|_| ErrorKind::InvalidInput)?;
    let code = unsafe {
        PackageFamilyNameFromFullName(
            name.as_ptr(),
            &mut length,
            family.as_mut_ptr(),
        )
    };
    if code != ERROR_SUCCESS {
        return Err(Error::from_raw_os_error(code as i32));
    }
    let family = wide(&family)?;
    let mut windows = vec![0; consts::PATH_UNITS];
    let length = unsafe {
        GetWindowsDirectoryW(windows.as_mut_ptr(), windows.len() as u32)
    };
    if length == 0 {
        return Err(Error::last_os_error());
    }
    let windows = wide(&windows)?.replace('\\', "/");
    let program = format!("{windows}/{}", consts::EXPLORER);
    let application = format!("{}\\{family}!{}", consts::SHELL, consts::APP);
    let process = builtins::process::spawn(
        &program,
        &[&application],
        &windows,
        consts::NULL_OUTPUT,
        consts::NULL_OUTPUT,
    )
    .await?;
    let status = loop {
        let status = builtins::process::status(process).await?;
        if status != consts::PROCESS_RUNNING {
            break status;
        }
        builtins::time::sleep(consts::PROCESS_POLL).await?;
    };
    builtins::process::release(process).await?;
    if status != 0 {
        bail!(
            InvalidData,
            "application activation exited with code {status}"
        );
    }
    Ok(())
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
