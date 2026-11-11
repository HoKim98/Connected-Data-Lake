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
// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
#[cfg(target_os = "macos")]
pub(crate) const TIMER_QUEUE_EMPTY: i32 = -1;
#[cfg(target_os = "macos")]
pub(crate) const TIMER_QUEUE_OPENING: i32 = -2;
#[cfg(target_os = "macos")]
pub(crate) const TIMER_REPLIES: i32 = 1;
#[cfg(target_os = "macos")]
pub(crate) const TIMER_REPLY_END_BYTES: u64 = 1;
#[cfg(target_os = "macos")]
pub(crate) const TIMER_REQUESTS: i32 = 16;
#[cfg(target_os = "macos")]
pub(crate) const TIMER_SLICE_MILLISECONDS: u64 = 10;
#[cfg(target_os = "macos")]
pub(crate) const TIMER_THREADS: usize = 1;
pub(crate) const STUN_BINDING_REQUEST: [u8; 2] = [0, 1];
pub(crate) const STUN_BINDING_SUCCESS: [u8; 2] = [1, 1];
pub(crate) const STUN_XOR_MAPPED_ADDRESS: u16 = 0x20;
pub(crate) const STUN_ATTRIBUTE_BYTES: usize = 4;
pub(crate) const STUN_IPV4_ADDRESS_BYTES: usize = 8;
pub(crate) const STUN_IPV4_FAMILY: u8 = 1;

#[cfg(target_os = "linux")]
pub(crate) mod linux {
    use core::{ffi::CStr, net::Ipv4Addr};

    // 교시: "VPN 설정은 컨트롤러 종료나 재부팅 혹은 컨테이너 재시작 시
    // 휘발되도록 보장되어야 한다."
    pub(crate) const CURRENT_NETNS: &CStr = c"/proc/thread-self/ns/net";
    pub(crate) const IP_FORWARD: &CStr = c"/proc/sys/net/ipv4/ip_forward";
    pub(crate) const FORWARD_ENABLED: &[u8] = b"1\n";
    pub(crate) const GATEWAY: Ipv4Addr = Ipv4Addr::new(169, 254, 0, 1);
    pub(crate) const INNER_LINK: &CStr = c"local";
    pub(crate) const INNER_WIREGUARD: &CStr = c"wireguard";
    pub(crate) const LINK_INFO_BYTES: usize = 16;
    pub(crate) const NETLINK_BYTES: usize = 1 << 20;
    pub(crate) const NESTED: u16 = 0x8000;
    pub(crate) const CREATE_EXCLUSIVE: u16 = 0x600;
    pub(crate) const CREATE_REPLACE: u16 = 0x500;
    pub(crate) const LINK_NAME: u16 = 3;
    pub(crate) const LINK_MTU: u16 = 4;
    pub(crate) const LINK_INFO: u16 = 18;
    pub(crate) const LINK_NETNS_FD: u16 = 28;
    pub(crate) const INFO_KIND: u16 = 1;
    pub(crate) const INFO_DATA: u16 = 2;
    pub(crate) const VETH_PEER: u16 = 1;
    pub(crate) const HOST_PREFIX: u8 = 32;
    pub(crate) const ROUTE_TABLE: u8 = 254;
    pub(crate) const ROUTE_PROTOCOL: u8 = 4;
    pub(crate) const ROUTE_LINK_SCOPE: u8 = 253;
    pub(crate) const ROUTE_UNICAST: u8 = 1;
    pub(crate) const ROUTE_ON_LINK: u32 = 4;
}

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
