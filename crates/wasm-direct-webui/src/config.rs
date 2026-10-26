use spin::Once;
use wasm_direct_console::{Config, io};
use wasm_direct_core::result::Result;

static CONFIG: Once<Config> = Once::new();

pub async fn load() -> Result<&'static Config> {
    if let Some(config) = CONFIG.get() {
        return Ok(config);
    }
    let bytes = io::read("/etc/wasm-direct-console/config.json").await?;
    let mut config: Config = serde_json::from_slice(&bytes)?;
    if let Some(path) = &config.client_secret_file {
        let bytes = io::read(path).await?;
        if bytes.len() > 4096 {
            return Err(wasm_direct_core::error::ErrorKind::InvalidInput.into());
        }
        config.client_secret =
            Some(alloc::string::String::from_utf8(bytes)?.trim().into());
    }
    config.validate()?;
    Ok(CONFIG.call_once(|| config))
}
