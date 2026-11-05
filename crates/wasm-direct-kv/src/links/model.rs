use alloc::{borrow::Cow, string::String, vec::Vec};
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
    // 교시: "샤딩과 RAFT의 경우, 각각 wasm-direct-shard, wasm-direct-raft
    // crate 로 library 를 만들어 의존성으로 사용한다."
    #[command(flatten)]
    pub shard: wasm_direct_shard::Config,
    #[command(flatten)]
    pub raft: wasm_direct_raft::Config,
    #[arg(long)]
    pub public_origin: String,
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
        // 교시: "Deployment 의 Pod 들이 자동으로 샤딩과 RAFT 를 이루는
        // 구조다." The library reads this guest's Pod identity through eDMA.
        let member = wasm_direct_shard::local_member().await?;
        let config = Self::try_parse_from(arguments(text, &member))
            .map_err(|_| ErrorKind::InvalidInput)?;
        config.check()?;
        Ok(config)
    }

    pub fn check(&self) -> Result<()> {
        if self.maximum_ttl_seconds == 0
            || self.capacity == 0
            || self.memory_bytes == 0
            || self.memory_bytes
                > consts::FRAME_BYTES / consts::MEMORY_FRAME_DIVISOR
        {
            return Err(ErrorKind::InvalidInput.into());
        }
        Ok(())
    }
}

#[inline(never)]
fn arguments<'a>(text: &'a str, member: &'a str) -> Vec<&'a str> {
    let mut args = Vec::new();
    args.push(consts::PROGRAM);
    for line in text.lines() {
        if !line.is_empty() {
            args.push(line);
        }
    }
    args.extend_from_slice(&[
        consts::SHARD_MEMBER,
        member,
        consts::RAFT_MEMBER,
        member,
    ]);
    args
}

// 교시: "그 자체로 콘솔과 아무 상관없는 다른 서비스 개발에도 기 배포되는
// 서비스를 그대로 사용할 계획이다."
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Create {
    pub destination: String,
    pub kind: String,
    pub payload: Value,
    pub ttl_seconds: Option<u64>,
}

#[derive(Clone, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Link {
    pub destination: String,
    pub kind: String,
    pub payload: Value,
    pub expires_at: u64,
}

// 교시: "기존 유효 링크와 TTL을 보존하고"
// The caller chooses one absolute clock value before submitting a mutation.
#[derive(Deserialize, Serialize)]
pub struct Mutation {
    pub now: u64,
    pub link: Link,
}

// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
// A namespace batch commits its ordered writes before reading the requested
// keys. Every value retains the caller's absolute expiry.
#[derive(Clone, Deserialize, Serialize)]
pub struct Batch<T = String> {
    pub client: [u8; consts::BATCH_CLIENT_BYTES],
    pub sequence: u64,
    pub puts: Vec<(T, T, u64)>,
    pub gets: Vec<T>,
}

#[derive(Deserialize, Serialize)]
pub struct BatchMutation<T = String> {
    pub now: u64,
    pub batch: Batch<T>,
}

// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
// The application borrows plain strings from its complete command frame.
// JSON escapes retain their decoded owned representation.
#[derive(Deserialize)]
pub struct BorrowedText<'a>(#[serde(borrow)] pub Cow<'a, str>);

// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
// The committed response keeps its typed values through the HTTP edge.
#[derive(Deserialize, Serialize)]
pub struct BatchValues<T> {
    pub written: usize,
    pub values: Vec<Option<T>>,
}

// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
// JSON strings borrow the received frame, with owned storage for escapes.
#[derive(Deserialize, Serialize)]
pub struct BorrowedValue<'a>(#[serde(borrow)] pub Cow<'a, str>, pub u64);

#[derive(Clone, Deserialize, Serialize)]
pub enum Client {
    Batch(String, Batch),
    Create(Create),
    Put(String, Link),
    Get(String),
    Health,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct Answer<T = Value> {
    pub status: u16,
    pub body: T,
}

impl<T> Answer<T> {
    pub fn new(status: u16, body: T) -> Self {
        Self { status, body }
    }
}
