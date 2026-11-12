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

#[cfg(target_os = "macos")]
pub(crate) mod macos {
    use core::ffi::{CStr, c_int, c_ulong};

    // 교시: "이렇게 생성한 인터페이스는 Windows/Linux/맥에서 네트워크
    // 인터페이스로 인식될 수 있어야 하며"
    // XNU net/if_utun.h, sys/kern_control.h and sys/sockio.h values.
    pub(crate) const UTUN_CONTROL: &CStr = c"com.apple.net.utun_control";
    pub(crate) const UTUN_OPT_IFNAME: c_int = 2;
    pub(crate) const CTLIOCGINFO: c_ulong = 0xc064_4e03;
    pub(crate) const SIOCAIFADDR: c_ulong = 0x8040_691a;
    pub(crate) const SIOCGIFFLAGS: c_ulong = 0xc020_6911;
    pub(crate) const SIOCSIFFLAGS: c_ulong = 0x8020_6910;
    pub(crate) const SIOCSIFMTU: c_ulong = 0x8020_6934;
    pub(crate) const NAME_BYTES: usize = 16;
    pub(crate) const SOCKADDR_BYTES: usize = 16;
    pub(crate) const FAMILY_HEADER: [u8; 4] = [0, 0, 0, 2];
    pub(crate) const PACKET_BYTES: usize = 65_540;
    pub(crate) const DATAGRAM_BYTES: usize = 65_535;
    pub(crate) const BURST: usize = 64;

    // XNU net/route.h: one RTM_ADD host route with RTF_UP, RTF_HOST and
    // RTF_STATIC, carrying RTA_DST and RTA_GATEWAY.
    pub(crate) const ROUTE_HEADER_BYTES: usize = 92;
    pub(crate) const ROUTE_VERSION: u8 = 5;
    pub(crate) const ROUTE_ADD: u8 = 1;
    pub(crate) const ROUTE_FLAGS: i32 = 0x1 | 0x4 | 0x800;
    pub(crate) const ROUTE_ADDRESSES: i32 = 0x1 | 0x2;
    pub(crate) const ROUTE_SEQUENCE: i32 = 1;

    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
    pub(crate) const OWNER_REQUESTS: i32 = 16;
    pub(crate) const OWNER_REPLIES: i32 = 1;
    pub(crate) const OWNER_REPLY_END_BYTES: u64 = 1;
    pub(crate) const OWNER_THREADS: usize = 1;
    pub(crate) const OWNER_SLICE_MILLISECONDS: u64 = 5;
    pub(crate) const OWNER_SLICE_STEPS: u64 = 20;

    // 교시: "VPN 명세를 준수하라."
    // WireGuard protocol and timer values.
    pub(crate) const CONSTRUCTION: &[u8] =
        b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
    pub(crate) const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
    pub(crate) const LABEL_MAC1: &[u8] = b"mac1----";
    pub(crate) const INITIATION: u8 = 1;
    pub(crate) const RESPONSE: u8 = 2;
    pub(crate) const TRANSPORT: u8 = 4;
    pub(crate) const INITIATION_BYTES: usize = 148;
    pub(crate) const RESPONSE_BYTES: usize = 92;
    pub(crate) const TRANSPORT_HEADER_BYTES: usize = 16;
    pub(crate) const TAG_BYTES: usize = 16;
    pub(crate) const MAC_BYTES: usize = 16;
    pub(crate) const TIMESTAMP_BYTES: usize = 12;
    pub(crate) const PADDING_BYTES: usize = 16;
    pub(crate) const TAI64_EPOCH: u64 = 0x4000_0000_0000_000a;
    pub(crate) const NANOSECONDS: i128 = 1_000_000_000;
    pub(crate) const REKEY_AFTER_NANOSECONDS: i128 = 120 * NANOSECONDS;
    pub(crate) const REJECT_AFTER_NANOSECONDS: i128 = 180 * NANOSECONDS;
    pub(crate) const REKEY_TIMEOUT_NANOSECONDS: i128 = 5 * NANOSECONDS;
    pub(crate) const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);
    pub(crate) const WINDOW_BITS: u64 = 64;
    pub(crate) const IPV4_HEADER_BYTES: usize = 20;
    pub(crate) const IPV4_VERSION: u8 = 4;

    // RFC 7693 BLAKE2s and RFC 2104 HMAC values.
    pub(crate) const BLAKE2S_BLOCK_BYTES: usize = 64;
    pub(crate) const BLAKE2S_PARAMETER: u32 = 0x0101_0000;
    pub(crate) const BLAKE2S_IV: [u32; 8] = [
        0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f,
        0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
    ];
    pub(crate) const BLAKE2S_LANES: [[usize; 4]; 8] = [
        [0, 4, 8, 12],
        [1, 5, 9, 13],
        [2, 6, 10, 14],
        [3, 7, 11, 15],
        [0, 5, 10, 15],
        [1, 6, 11, 12],
        [2, 7, 8, 13],
        [3, 4, 9, 14],
    ];
    pub(crate) const BLAKE2S_SIGMA: [[usize; 16]; 10] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    ];
    pub(crate) const HMAC_INNER: u8 = 0x36;
    pub(crate) const HMAC_OUTER: u8 = 0x5c;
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
