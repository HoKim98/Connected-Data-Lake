// 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며, 콘솔은 stateless
// frontend 일 뿐이다."
mod consts;
mod dashboards;
mod notifications;

use serde::Serialize;
use serde_json::Value;
use wasm_direct_console::User;
use wasm_direct_core::result::Result;
use wasm_direct_fs::Filesystem;

// 교시: "자동 업데이트 기능으로 컨트롤러를 무중단 배포하라."
#[cfg(all(windows, feature = "lifecycle", feature = "filesystem"))]
pub(crate) use consts::OPERATION;

#[cfg(all(windows, feature = "lifecycle", feature = "filesystem"))]
pub(crate) fn contains(path: &str) -> bool {
    path == consts::DASHBOARDS_PATH
        || path == consts::NOTIFICATIONS_PATH
        || path.starts_with(consts::NOTIFICATIONS_PAGES_PATH)
        || path == consts::NOTIFICATIONS_READ_PATH
}

pub(crate) async fn dispatch(
    settings: &crate::Settings,
    user: &User,
    path: &str,
    method: &str,
    body: &[u8],
) -> Result<Value> {
    let bytes = if path == consts::DASHBOARDS_PATH {
        dashboards::dispatch(settings, user, method, body).await?
    } else {
        notifications::dispatch(settings.filesystem, user, method, path, body)
            .await?
    };
    Ok(serde_json::from_slice(&bytes)?)
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
// The workspace task owns publication and replies after durable completion.
async fn publish<T: Serialize>(
    fs: Filesystem,
    path: &str,
    value: &T,
) -> Result<()> {
    fs.write(path, &serde_json::to_vec(value)?).await?;
    fs.flush().await
}
