//! Compact physical-host samples, separate from immutable inventory revisions.
use alloc::{string::String, vec::Vec};
use serde::{Deserialize, Serialize};
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Disk {
    pub name: String,
    // 교시: "고유 UUID 를 지원하는 경우 그 값을 그대로 사용하고, 그렇지 않다면
    // 식별가능하고 불변하며 고유한 물리적 값들을 활용해 재현가능한 UUID 를
    // 사용하라."
    pub native_id: String,
    pub mount_point: String,
    pub filesystem: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Network {
    pub name: String,
    pub received_bytes_per_second: u64,
    pub transmitted_bytes_per_second: u64,
    pub received_bytes: u64,
    pub transmitted_bytes: u64,
    pub capacity_bits_per_second: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receive_capacity_bits_per_second: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transmit_capacity_bits_per_second: Option<u64>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Sample {
    pub sampled_at: i64,
    pub cpu_count: u32,
    pub cpu_percent: f32,
    pub total_memory_bytes: u64,
    pub available_memory_bytes: u64,
    pub disks: Vec<Disk>,
    pub networks: Vec<Network>,
    pub desktop_sessions: u32,
    // 교시: "Windows 에서는 D: 와 같이 드라이브로, Linux 에서는 gvfs 를
    // 우선 사용하되 없으면 /run (root) 혹은 /run/user/<uid> (user) 등에서
    // 적절한 하위 디렉토리 구성을 하여 마운트하라."
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub mount_locations: Vec<String>,
}
