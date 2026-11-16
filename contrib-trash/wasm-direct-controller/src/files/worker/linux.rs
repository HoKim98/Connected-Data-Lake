//! Browser filesystem commands keep their serial owner's native identity.

use crate::{Settings, platform::credentials::Credentials};
use serde_json::Value;
use wasm_direct_console::Document;
use wasm_direct_core::result::Result;

// 교시: "컨트롤러는 모든 권한을 무제한으로 여므로, 권한 제어나 접근 제한
// 기능이 존재하면 안 된다."
pub(super) async fn credentials(
    settings: &Settings,
    document: &Document,
    location: Option<&str>,
    request: &Value,
) -> Result<Option<Credentials>> {
    let Some(location) = location.or_else(|| request["location"].as_str())
    else {
        return Ok(None);
    };
    let source = super::super::locations(settings, document, Some(location))
        .await?
        .into_iter()
        .find(|source| source.id == location);
    let Some(source) = source.filter(|source| !source.virtual_filesystem)
    else {
        return Ok(None);
    };
    let path =
        super::super::name(request["path"].as_str().unwrap_or_default())?;
    Credentials::for_path(&source.root.join(path)).await
}
