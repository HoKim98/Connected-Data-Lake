//! Package identity and the machine store provisioned by Windows deployment.

mod consts;

use alloc::{string::String, vec, vec::Vec};
use core::ptr::null_mut;
use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind},
    path::PathBuf,
    result::Result,
};
use windows_sys::Win32::{
    Foundation::{APPMODEL_ERROR_NO_PACKAGE, ERROR_SUCCESS},
    Storage::Packaging::Appx::{
        GetCurrentPackageFamilyName, GetCurrentPackagePath,
    },
    System::Registry::{
        HKEY_LOCAL_MACHINE, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
        RRF_SUBKEY_WOW6464KEY, RegGetValueW,
    },
};

pub struct Package {
    pub installation: PathBuf,
    pub state: PathBuf,
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

fn string(buffer: &[u16]) -> Result<String> {
    let length = buffer
        .iter()
        .position(|unit| *unit == 0)
        .ok_or(ErrorKind::InvalidData)?;
    String::from_utf16(&buffer[..length])
        .map_err(|_| ErrorKind::InvalidData.into())
}

impl Package {
    pub fn current() -> Result<Option<Self>> {
        let mut buffer = vec![0; consts::PATH_UNITS];
        let mut length = buffer.len() as u32;
        let status = unsafe {
            GetCurrentPackageFamilyName(&mut length, buffer.as_mut_ptr())
        };
        if status == APPMODEL_ERROR_NO_PACKAGE {
            return Ok(None);
        }
        if status != ERROR_SUCCESS {
            return Err(Error::from_raw_os_error(status as i32));
        }
        let family = string(&buffer)?;
        length = buffer.len() as u32;
        let status =
            unsafe { GetCurrentPackagePath(&mut length, buffer.as_mut_ptr()) };
        if status != ERROR_SUCCESS {
            return Err(Error::from_raw_os_error(status as i32));
        }
        let installation =
            PathBuf::try_from(string(&buffer)?.replace('\\', "/"))?;
        length = (buffer.len() * size_of::<u16>()) as u32;
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                wide(consts::REPOSITORY_KEY).as_ptr(),
                wide(consts::REPOSITORY_VALUE).as_ptr(),
                RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_SUBKEY_WOW6464KEY,
                null_mut(),
                buffer.as_mut_ptr().cast(),
                &mut length,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(Error::from_raw_os_error(status as i32));
        }
        let state = PathBuf::try_from(string(&buffer)?.replace('\\', "/"))?
            .join(consts::FAMILIES)
            .join(&family)
            .join(consts::MACHINE);
        Ok(Some(Self {
            installation,
            state,
        }))
    }

    pub async fn validate_state(&self) -> Result<()> {
        // This directory belongs to deployment. Creating it here would lose
        // the package's uninstall cleanup and access-control guarantees.
        let metadata = builtins::fs::statx(&self.state).await?;
        if !metadata.is_dir() {
            return Err(ErrorKind::NotADirectory.into());
        }
        Ok(())
    }

    pub fn template(&self) -> PathBuf {
        self.installation.join(consts::TEMPLATE)
    }
}

#[cfg(feature = "lifecycle")]
pub async fn session() -> Result<()> {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Launch {
        console_origin: String,
        controller_url: String,
    }

    let package = Package::current()?.ok_or(ErrorKind::NotFound)?;
    let bytes = crate::configuration::read(&package.template()).await?;
    if bytes.len() > crate::consts::CONFIG_BYTES {
        return Err(ErrorKind::InvalidData.into());
    }
    let launch: Launch = serde_json::from_slice(&bytes)?;
    let address = launch
        .controller_url
        .strip_prefix("http://")
        .and_then(|value| value.parse::<core::net::SocketAddr>().ok())
        .filter(|value| value.ip().is_loopback() && value.port() != 0)
        .ok_or(ErrorKind::InvalidData)?;
    if !launch.console_origin.starts_with("https://")
        || launch
            .console_origin
            .bytes()
            .any(|byte| byte <= 32 || byte == 127)
    {
        return Err(ErrorKind::InvalidData.into());
    }
    let (shutdown, work) = crate::shutdown::Signal::open().await?;
    let result = super::windows::tray(&launch.console_origin, &shutdown).await;
    let stopped = if result.is_ok() {
        stop(address).await
    } else {
        Ok(())
    };
    let closed = shutdown.close().await;
    let joined = work.await;
    result.and(stopped).and(closed).and(joined)
}

#[cfg(feature = "lifecycle")]
async fn stop(address: core::net::SocketAddr) -> Result<()> {
    let mut client = wasm_direct_http::HttpClient::connect(address).await?;
    let result = async {
        let mut request = client.post(consts::LIFECYCLE);
        request.header("Host", &address.to_string())?;
        request.header("Content-Type", "application/json")?;
        let response = request.body(consts::STOP).await?.response().await?;
        let status = response.status();
        let _ = response.body().await?;
        if status != 200 {
            return Err(ErrorKind::ConnectionAborted.into());
        }
        Ok(())
    }
    .await;
    result.and(client.close().await)
}
