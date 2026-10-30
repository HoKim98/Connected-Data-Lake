//! Replaceable process execution over handles owned by the resident eDMA
//! runtime.

mod consts;
#[cfg(windows)]
mod output;
#[cfg(windows)]
mod owner;
#[cfg(windows)]
mod windows;
pub use consts::FAILED;
#[cfg(windows)]
pub(crate) use windows::execute;

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use serde::{Deserialize, Serialize};

// 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며,
// 예외는 없다."
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Job {
    pub tool: String,
    pub args: Vec<String>,
}

impl Job {
    pub fn new(tool: &str, args: &[&str]) -> Self {
        Self {
            tool: tool.to_string(),
            args: args.iter().map(ToString::to_string).collect(),
        }
    }
}

// 교시: "오류 등 중요 진단 정보만 포함해야 한다."
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct Exit {
    pub program: String,
    pub args: Vec<String>,
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
    pub millis: u64,
}

impl Exit {
    pub fn reason(&self) -> String {
        let text = self.stderr.trim();
        if text.is_empty() {
            format!("{} exits {}", self.program, self.code)
        } else {
            text.to_string()
        }
    }

    pub const fn ok(&self) -> bool {
        self.code == 0
    }
}

// 교시: "로그 파일은 실행 시 1개가 자동 생성되며, 생애주기와
// 함께해야 하며" "오류 등 중요 진단 정보만 포함해야 한다."
// Process output crosses the module boundary as data. The resident owns
// the diagnostic destination and records the original bytes after release.
#[derive(Default, Deserialize, Serialize)]
pub struct Completion {
    pub code: i32,
    pub error: Vec<u8>,
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
// 끊기지 않게 하는 것을 포함한다."
// Module boundaries carry bytes. Process identifiers refer to the resident's
// eDMA table and remain valid when a controller generation is replaced.
#[derive(Deserialize, Serialize)]
pub enum Request {
    Batch(Batch),
    Spawn {
        program: String,
        arguments: Vec<String>,
        directory: String,
        stdout: String,
        stderr: String,
    },
    Status(u64),
    Terminate(u64),
    Release(u64),
}

#[derive(Deserialize, Serialize)]
pub struct Run {
    pub job: Job,
    pub program: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub struct Batch {
    pub jobs: Vec<Run>,
    pub directory: String,
    pub concurrency: usize,
    pub deadline_ms: u64,
    pub poll_ms: u64,
}
