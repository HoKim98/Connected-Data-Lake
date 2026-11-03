use super::{absolute_path, consts, native_path};
use crate::Settings;
use wasm_direct_core::{
    builtins::fs, error::Error, fd::AsRawFd, fs::FileOptions, result::Result,
};

pub(crate) async fn owner(
    _settings: &Settings,
    path: &std::path::Path,
) -> Result<()> {
    let path = absolute_path(&native_path(path)?).await?;
    let metadata = fs::statx(&path).await?;
    if metadata.mode & consts::PERMISSION_BITS == consts::OWNER_PERMISSIONS {
        return Ok(());
    }
    let file = fs::open_file(&path, FileOptions::default().read_only()).await?;
    // 교시: "컨트롤러가 ip 등 외부 프로그램 실행을 실행하는 역겨운 행위는
    // gst-launch-1.0 등 내가 친히 명시적 허가한 것들 외에 절대 허가하지
    // 않는다." SAFETY: the descriptor remains open for the native
    // permission update.
    let result =
        if unsafe { libc::fchmod(file.as_raw_fd(), consts::OWNER_PERMISSIONS) }
            == 0
        {
            Ok(())
        } else {
            Err(Error::last_os_error())
        };
    result.and(file.close().await)
}
