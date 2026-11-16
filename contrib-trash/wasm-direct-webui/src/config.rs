use wasm_direct_console::config::Config;
use wasm_direct_core::{
    fs, path::PathBuf, result::Result, serde::BytesDeserialize,
};

use crate::consts;

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라 wasm-direct-core
// task spawn + pipe2 로" Each request reads the settings file in one eDMA
// read, so the guest holds zero shared state.
pub async fn load() -> Result<Config> {
    let bytes = fs::read(&PathBuf::try_from(consts::CONFIG)?).await?;
    bytes.parse_json_bytes().await
}
