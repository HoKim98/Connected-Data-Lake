use alloc::{string::String, vec::Vec};
use clap::Parser;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use wasm_direct_core::{error::ErrorKind, fs, path::PathBuf, result::Result};

use super::consts;

// 교시: "TTL 값 등도 helm values 로 수정할 수 있게 한다."
// 교시: "모든 설정은 Clap 으로만 입력받아야 한다."
#[derive(Clone, Parser)]
#[command(disable_help_flag = true, disable_version_flag = true)]
pub struct Config {
    #[arg(long)]
    pub public_origin: String,
    #[arg(long)]
    pub console_origin: String,
    // 교시: "TTL 은 발급자가 옵션값으로 매번 지정하는 소프트리밋과 배포 시의
    // 환경변수로 강제하는 하드리밋으로 구분한다. 환경변수가 불가능하면 다른
    // 방법도 좋다."
    #[arg(long)]
    pub maximum_ttl_seconds: u64,
    #[arg(long)]
    pub capacity: usize,
    #[arg(long)]
    pub memory_bytes: usize,
}

impl Config {
    pub async fn read() -> Result<Self> {
        let bytes = fs::read(&PathBuf::try_from(consts::CONFIG)?).await?;
        let text = core::str::from_utf8(&bytes)?;
        let config = Self::try_parse_from(arguments(text))
            .map_err(|_| ErrorKind::InvalidInput)?;
        config.check()?;
        Ok(config)
    }

    pub fn check(&self) -> Result<()> {
        if self.maximum_ttl_seconds == 0
            || self.capacity == 0
            || self.memory_bytes == 0
            || self.memory_bytes > consts::FRAME_BYTES / 2
        {
            return Err(ErrorKind::InvalidInput.into());
        }
        Ok(())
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

// 교시: "파일시스템 공유 초대링크, 원격 데스크톱 초대링크, 권한 요청,
// 계정 연동 등 다양한 목적으로 사용될 수 있다."
#[derive(Clone, Copy, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Oidc,
    Filesystem,
    Desktop,
    Permission,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Create {
    pub kind: Kind,
    pub payload: Value,
    pub ttl_seconds: Option<u64>,
}

#[derive(Clone, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Link {
    pub kind: Kind,
    pub payload: Value,
    pub expires_at: u64,
}

#[derive(Clone, Deserialize, Serialize)]
pub enum Client {
    Create(Create),
    Put(String, Link),
    Get(String),
    Health,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct Answer {
    pub status: u16,
    pub body: Value,
}

impl Answer {
    pub fn new(status: u16, body: Value) -> Self {
        Self { status, body }
    }
}
