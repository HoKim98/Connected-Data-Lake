//! The shared modec commands exposed through the existing Guest work ABI.
//! 교시: "마이그레이션은 모두 일회성으로 실시하고, 코드를 남기지 않는다."

use wasm_direct_core::{export, result::Result};

#[export(namespace = "modec", name = "config-export")]
pub async fn config_export() -> Result<()> {
    crate::commands::config_export().await
}

#[export(namespace = "modec", name = "validate")]
pub async fn validate() -> Result<()> {
    crate::commands::validate().await
}

#[export(namespace = "modec", name = "route")]
pub async fn route() -> Result<()> {
    crate::commands::route().await
}

#[export(namespace = "modec", name = "acknowledge")]
pub async fn acknowledge() -> Result<()> {
    crate::commands::acknowledge().await
}

#[export(namespace = "modec", name = "safe-server")]
pub async fn safe_server() -> Result<()> {
    crate::commands::safe_server().await
}

#[export(namespace = "modec", name = "safe-server-inherited")]
pub async fn safe_server_inherited() -> Result<()> {
    crate::commands::safe_server_inherited().await
}

#[export(namespace = "modec", name = "safe-tool")]
pub async fn safe_tool() -> Result<()> {
    crate::commands::safe_tool().await
}

#[export(namespace = "modec", name = "retry")]
pub async fn retry() -> Result<()> {
    crate::commands::retry().await
}

#[export(namespace = "modec", name = "events")]
pub async fn events() -> Result<()> {
    crate::commands::events().await
}

#[export(namespace = "modec", name = "registry")]
pub async fn registry() -> Result<()> {
    crate::commands::registry().await
}

#[export(namespace = "modec", name = "probe")]
pub async fn probe() -> Result<()> {
    crate::commands::probe().await
}

#[export(namespace = "modec", name = "files")]
pub async fn files() -> Result<()> {
    crate::commands::file_command().await
}

#[export(namespace = "modec", name = "mail")]
pub async fn mail() -> Result<()> {
    crate::commands::mail_command().await
}

#[export(namespace = "modec", name = "route-verify")]
pub async fn route_verify() -> Result<()> {
    crate::commands::route_verify().await
}

#[export(namespace = "modec", name = "route-update")]
pub async fn route_update() -> Result<()> {
    crate::commands::route_update().await
}

#[export(namespace = "modec", name = "route-report")]
pub async fn route_report() -> Result<()> {
    crate::commands::route_report().await
}
