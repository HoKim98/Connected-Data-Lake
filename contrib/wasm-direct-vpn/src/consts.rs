// 교시: "상수값은 crate별 consts.rs, gated subsystem이면 mod별 consts.rs."
pub(crate) const KEY_BYTES: usize = 32;
pub(crate) const DEFAULT_MTU: u32 = 1420;
pub(crate) const DEFAULT_KEEPALIVE: u16 = 25;

pub(crate) const STUN_COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
pub(crate) const STUN_HEADER_BYTES: usize = 20;
pub(crate) const STUN_RESPONSE_BYTES: usize = 2048;
pub(crate) const STUN_RETRY_MS: [u64; 3] = [500, 1000, 1000];
#[cfg(unix)]
pub(crate) const STUN_RECEIVE_INTERVAL_MS: u64 = 20;
pub(crate) const STUN_BINDING_REQUEST: [u8; 2] = [0, 1];
pub(crate) const STUN_BINDING_SUCCESS: [u8; 2] = [1, 1];
pub(crate) const STUN_XOR_MAPPED_ADDRESS: u16 = 0x20;
pub(crate) const STUN_ATTRIBUTE_BYTES: usize = 4;
pub(crate) const STUN_IPV4_ADDRESS_BYTES: usize = 8;
pub(crate) const STUN_IPV4_FAMILY: u8 = 1;

#[cfg(windows)]
pub(crate) mod windows {
    pub(crate) const STUN_EVENTS: i32 = 4;
    pub(crate) const STUN_REPLIES: i32 = 1;

    // 교시: "VPN 명세를 준수하라."
    // WireGuardNT api/wireguard.h interface and peer flags.
    pub(crate) const INTERFACE_HAS_PRIVATE_KEY: u32 = 1 << 1;
    pub(crate) const INTERFACE_HAS_LISTEN_PORT: u32 = 1 << 2;
    pub(crate) const INTERFACE_REPLACE_PEERS: u32 = 1 << 3;
    pub(crate) const PEER_HAS_PUBLIC_KEY: u32 = 1 << 0;
    pub(crate) const PEER_HAS_PRESHARED_KEY: u32 = 1 << 1;
    pub(crate) const PEER_HAS_KEEPALIVE: u32 = 1 << 2;
    pub(crate) const PEER_HAS_ENDPOINT: u32 = 1 << 3;
    pub(crate) const PEER_REPLACE_ALLOWED_IPS: u32 = 1 << 5;
    pub(crate) const PEER_REMOVE: u32 = 1 << 6;
    pub(crate) const PEER_UPDATE_ONLY: u32 = 1 << 7;
    pub(crate) const ADAPTER_UP: u32 = 1;
    pub(crate) const IPV4_HOST_PREFIX: u8 = 32;
    pub(crate) const NATIVE_ALIGNMENT: usize = 8;
    pub(crate) const ADAPTER_NAME: &str = "Wasm Direct";
}
