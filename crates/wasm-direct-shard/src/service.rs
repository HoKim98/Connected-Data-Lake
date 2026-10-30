use alloc::{format, string::String};

use crate::consts;

// 교시: "kv 와 relay 에 shard 와 raft 코드가 존재할 수 없다."
// Products submit operations to the library task inside their own guest.
pub use wasm_direct_raft::Client;

// 교시: "모든 환경변수와 CLI 인자는 Clap 을 통해서 받아야만 한다."
#[derive(Clone)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
#[cfg_attr(feature = "clap", group(id = "shard"))]
pub struct Config {
    /// Headless Service DNS name or an absolute mounted membership path.
    #[cfg_attr(
        feature = "clap",
        arg(id = "shard-discovery", long = "shard-discovery", env = "WASM_DIRECT_SHARD_DISCOVERY")
    )]
    pub discovery: String,
    /// This Pod's IP address, supplied by guest discovery.
    #[cfg_attr(
        feature = "clap",
        arg(id = "shard-member", long = "shard-member", env = "WASM_DIRECT_SHARD_MEMBER")
    )]
    pub member: String,
    #[cfg_attr(feature = "clap", arg(id = "shard-peer-port", long = "shard-peer-port", env = "WASM_DIRECT_SHARD_PEER_PORT", default_value_t = consts::PEER_PORT))]
    pub peer_port: u16,
    #[cfg_attr(feature = "clap", arg(id = "shard-replicas", long = "shard-replicas", env = "WASM_DIRECT_SHARD_REPLICAS", default_value_t = consts::REPLICAS))]
    pub replicas: usize,
}
