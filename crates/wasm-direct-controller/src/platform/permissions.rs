use super::{absolute_path, consts, native_path};
use crate::Settings;
use wasm_direct_core::{
    builtins::{fs, process},
    error::{ErrorKind, bail},
    result::Result,
};

pub(crate) async fn owner(
    settings: &Settings,
    path: &std::path::Path,
) -> Result<()> {
    let path = absolute_path(&native_path(path)?).await?;
    let metadata = fs::statx(&path).await?;
    if metadata.mode & consts::PERMISSION_BITS == consts::OWNER_PERMISSIONS {
        return Ok(());
    }
    let program = settings
        .tools()
        .resolve("chmod")
        .await
        .ok_or(ErrorKind::NotFound)?;
    let handle = process::spawn(
        &program,
        &[consts::OWNER_PERMISSIONS_ARGUMENT, &path],
        "/",
        "",
        "",
    )
    .await?;
    let result = async {
        let code =
            process::wait(handle, consts::PERMISSIONS_TIMEOUT_MILLISECONDS)
                .await?;
        if code != 0 {
            bail!(Other, "owner permissions: chmod exits {code}");
        }
        Ok(())
    }
    .await;
    if result.is_err() {
        let _ = process::terminate(handle).await;
    }
    result.and(process::release(handle).await)
}
