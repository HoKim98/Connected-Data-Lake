use alloc::{string::String, vec::Vec};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use wasm_direct_core::{error::ErrorKind, result::Result};

use super::consts;

// 교시: "TTL 값 등도 helm values 로 수정할 수 있게 한다."
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Config {
    pub public_origin: String,
    pub console_origin: String,
    pub shard: usize,
    pub member: usize,
    pub peers: Vec<String>,
    // 교시: "TTL 은 발급자가 옵션값으로 매번 지정하는 소프트리밋과 배포 시의
    // 환경변수로 강제하는 하드리밋으로 구분한다. 환경변수가 불가능하면 다른
    // 방법도 좋다."
    pub maximum_ttl_seconds: u64,
    pub capacity: usize,
    pub memory_bytes: usize,
    pub heartbeat_ms: u64,
    pub election_ms: u64,
    pub request_ms: u64,
}

impl Config {
    pub fn check(&self) -> Result<()> {
        if self.shard >= consts::PREFIXES.len()
            || self.member >= self.peers.len()
            || self.peers.is_empty()
            || self.peers.len() % 2 == 0
            || self.maximum_ttl_seconds == 0
            || self.capacity == 0
            || self.memory_bytes == 0
            || self.memory_bytes > consts::FRAME_BYTES / 2
            || self.heartbeat_ms == 0
            || self.election_ms <= self.heartbeat_ms * 2
            || self.request_ms <= self.election_ms
        {
            return Err(ErrorKind::InvalidInput.into());
        }
        Ok(())
    }
}

// 교시: "파일시스템 공유 초대링크, 원격 데스크톱 초대링크, 권한 요청,
// 계정 연동 등 다양한 목적으로 사용될 수 있다."
#[derive(Clone, Copy, Deserialize, Serialize)]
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

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Link {
    pub kind: Kind,
    pub payload: Value,
    pub expires_at: u64,
}

#[derive(Clone, Deserialize, Serialize)]
pub enum Client {
    Create(Create),
    Get(String),
    Health,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct Answer {
    pub status: u16,
    pub body: Value,
    pub leader: Option<usize>,
}

impl Answer {
    pub fn new(status: u16, body: Value) -> Self {
        Self {
            status,
            body,
            leader: None,
        }
    }

    pub fn leader(leader: Option<usize>) -> Self {
        Self {
            status: 503,
            body: serde_json::json!({}),
            leader,
        }
    }
}
