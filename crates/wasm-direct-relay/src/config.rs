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
    // 교시: "shard raft 는 라이브러리라고"
    #[command(flatten)]
    pub shard: wasm_direct_shard::Config,
    #[command(flatten)]
    pub raft: wasm_direct_raft::Config,
    #[arg(long, default_value = consts::OWNER)]
    pub owner: SocketAddr,
    #[arg(long, default_value_t = consts::SESSION_PORT)]
    pub session_port: u16,
    #[arg(long, default_value_t = consts::TOKEN_BYTES)]
    pub max_token_bytes: usize,
    #[arg(long, default_value_t = consts::KEY_BYTES)]
    pub max_key_bytes: usize,
    // 교시: "릴레이 서버는 원격데스크톱 등 고부하 연산을 맡을 수 없다.
    // 관련 접속은 HTTP 405 로 우선 처리한다."
    #[arg(long, default_values = consts::DATA_PATHS)]
    pub data_path: Vec<String>,
    // 교시: "시간 제한을 넘기거나 예기치 못한 대용량 전송이 오가는 경우에
    // 강제로 연결을 끊으며, 이러한 설정과 임계치 등 일체를 helm values 로
    // 설정한다."
    #[arg(long, default_value_t = consts::REQUEST_MILLISECONDS)]
    pub request_milliseconds: u64,
    #[arg(long, default_value_t = consts::REQUEST_BYTES)]
    pub request_bytes: u64,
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
        if config.max_token_bytes == 0
            || config.max_key_bytes == 0
            || config.request_milliseconds == 0
            || config.request_bytes == 0
            || !config.owner.ip().is_loopback()
        {
            return Err(ErrorKind::InvalidInput.into());
        }
        Ok(config)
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
