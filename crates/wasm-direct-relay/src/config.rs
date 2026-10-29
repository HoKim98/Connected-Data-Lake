use alloc::{string::String, vec::Vec};
use clap::Parser;
use core::net::SocketAddr;
use wasm_direct_core::{error::ErrorKind, fs, path::PathBuf, result::Result};

use crate::consts;

// 교시: "모든 설정은 Clap 으로만 입력받아야 한다."
// The mounted file holds one Clap argument per line. Parsing receives
// explicit arguments; the guest's I/O stays with eDMA.
#[derive(Clone, Parser)]
#[command(disable_help_flag = true, disable_version_flag = true)]
pub struct Config {
    #[arg(long, default_value = consts::OWNER)]
    pub owner: SocketAddr,
    #[arg(long, default_value_t = consts::TOKEN_BYTES)]
    pub max_token_bytes: usize,
    #[arg(long, default_value_t = consts::KEY_BYTES)]
    pub max_key_bytes: usize,
}

impl Config {
    pub async fn read() -> Result<Self> {
        let bytes = fs::read(&PathBuf::try_from(consts::CONFIG)?).await?;
        let text = core::str::from_utf8(&bytes)?;
        let config = Self::try_parse_from(arguments(text))
            .map_err(|_| ErrorKind::InvalidInput)?;
        if config.max_token_bytes == 0
            || config.max_key_bytes == 0
            || !config.owner.ip().is_loopback()
        {
            return Err(ErrorKind::InvalidInput.into());
        }
        Ok(config)
    }
}

#[inline(never)]
fn arguments(text: &str) -> Vec<&str> {
    let mut args = Vec::new();
    args.push(consts::PROGRAM);
    for line in text.lines() {
        if !line.is_empty() {
            args.push(line);
        }
    }
    args
}
