use alloc::{format, string::String};

use crate::consts;

// 교시: "kv 와 relay 에 shard 와 raft 코드가 존재할 수 없다."
// Products submit operations to the library task inside their own guest.

// 교시: "모든 환경변수와 CLI 인자는 Clap 을 통해서 받아야만 한다."
#[derive(Clone)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
#[cfg_attr(feature = "clap", group(id = consts::GROUP))]
pub struct Config {
    /// Discovery Service name or its cluster DNS name, read via
    /// EndpointSlices.
    #[cfg_attr(
        feature = "clap",
        arg(id = consts::ARG_DISCOVERY, long = consts::ARG_DISCOVERY, env = consts::ENV_DISCOVERY)
    )]
    pub discovery: String,
    /// This Pod's IP address, supplied by guest discovery.
    #[cfg_attr(
        feature = "clap",
        arg(id = consts::ARG_MEMBER, long = consts::ARG_MEMBER, env = consts::ENV_MEMBER)
    )]
    pub member: String,
    // 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라."
    #[cfg_attr(feature = "clap", arg(long = consts::ARG_IDENTITY, env = consts::ENV_IDENTITY, default_value = consts::IDENTITY_PATH))]
    pub identity: String,
    #[cfg_attr(feature = "clap", arg(id = consts::ARG_PEER_PORT, long = consts::ARG_PEER_PORT, env = consts::ENV_PEER_PORT, default_value_t = consts::PEER_PORT))]
    pub peer_port: u16,
    #[cfg_attr(feature = "clap", arg(id = consts::ARG_REPLICAS, long = consts::ARG_REPLICAS, env = consts::ENV_REPLICAS, default_value_t = consts::REPLICAS))]
    pub replicas: usize,
    // 교시: "공동 저장 공간 ... 에 상태 저장"
    #[cfg_attr(feature = "clap", arg(long = consts::ARG_STORAGE, env = consts::ENV_STORAGE, default_value = consts::STORAGE_ROOT))]
    pub storage: String,
    #[cfg_attr(feature = "clap", arg(long = consts::ARG_POOLS, env = consts::ENV_POOLS, default_value = consts::EMPTY))]
    pub pools: String,
    #[cfg_attr(feature = "clap", arg(long = consts::ARG_SERVICE, env = consts::ENV_SERVICE))]
    pub service: String,
    #[cfg_attr(feature = "clap", arg(long = consts::ARG_GATEWAY, env = consts::ENV_GATEWAY))]
    pub gateway: String,
    #[cfg_attr(feature = "clap", arg(long = consts::ARG_HOST, env = consts::ENV_HOST))]
    pub host: String,
    #[cfg_attr(feature = "clap", arg(long = consts::ARG_HEADER, env = consts::ENV_HEADER, default_value = consts::EMPTY))]
    pub header: String,
    #[cfg_attr(feature = "clap", arg(long = consts::ARG_PREFIX, env = consts::ENV_PREFIX, default_value = consts::EMPTY))]
    pub prefix: String,
    #[cfg_attr(feature = "clap", arg(long = consts::ARG_API, env = consts::ENV_API, default_value = consts::KUBERNETES_ORIGIN))]
    pub api: String,
    #[cfg_attr(feature = "clap", arg(long = consts::ARG_CREDENTIALS, env = consts::ENV_CREDENTIALS, default_value = consts::SERVICE_ACCOUNT))]
    pub credentials: String,
    #[cfg_attr(feature = "clap", arg(long = consts::ARG_REQUEST_PORT, env = consts::ENV_REQUEST_PORT, default_value_t = consts::REQUEST_PORT))]
    pub request_port: u16,
}
