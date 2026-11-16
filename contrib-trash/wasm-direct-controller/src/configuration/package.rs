//! Native package configuration uses the installed controller's eDMA runtime.
mod consts;

use serde_json::Value;
use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind, bail},
    fd::AsRawFd,
    fs::{File, FileOptions},
    path::{Path, PathBuf},
    result::Result,
};

// 교시: "패키징에 씨발 curl jq libnice gtk3 따위가 왜 필요한데 또라이
// 새끼들아 트레이 아이콘용이라 하면 gtk3 까지는 말이라도 되지 나머진 뭐냐
// 씨발아"
pub async fn install(template: &Path, destination: &Path) -> Result<()> {
    let package: Value = serde_json::from_slice(&super::read(template).await?)?;
    let mut document = match super::read(destination).await {
        Ok(bytes) => serde_json::from_slice::<Value>(&bytes)?,
        Err(error) if *error.kind() == ErrorKind::NotFound => package.clone(),
        Err(error) => return Err(error),
    };
    let fields = document.as_object_mut().ok_or(ErrorKind::InvalidData)?;
    for field in consts::PACKAGE_FIELDS {
        fields.insert(
            field.into(),
            package.get(field).ok_or(ErrorKind::InvalidData)?.clone(),
        );
    }
    let bytes = serde_json::to_vec(&document)?;
    if bytes.len() > crate::consts::CONFIG_BYTES {
        bail!(InvalidData, "controller configuration exceeds 4 KiB");
    }
    let parent = destination.parent().ok_or(ErrorKind::InvalidInput)?;
    builtins::fs::mkdir(
        &PathBuf::try_from(parent)?,
        consts::DIRECTORY_PERMISSIONS,
        true,
    )
    .await?;
    let file = File::open(
        destination,
        FileOptions::default().write_only().create().truncate(),
    )
    .await?;
    let written = async {
        // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며,
        // OS 의존성이 극도로 높은 경우 외엔 예외는 없다."
        // SAFETY: the package owner retains this live eDMA file descriptor.
        if unsafe { libc::fchmod(file.as_raw_fd(), consts::CONFIG_PERMISSIONS) }
            != 0
        {
            return Err(Error::last_os_error());
        }
        let mut offset = 0;
        while offset < bytes.len() {
            let size =
                file.write_to(offset as i64, &bytes[offset..]).await? as usize;
            if size == 0 {
                return Err(ErrorKind::WriteZero.into());
            }
            offset += size;
        }
        file.flush().await
    }
    .await;
    written.and(file.close().await)
}
