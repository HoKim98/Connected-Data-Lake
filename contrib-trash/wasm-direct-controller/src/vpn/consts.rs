// 교시: "상수값은 crate별 consts.rs, gated subsystem이면 mod별 consts.rs."
pub(super) const COMMAND_CAPACITY: i32 = 32;
pub(super) const REPLY_CAPACITY: i32 = 1;
pub(super) const KEY_BYTES: usize = 32;
pub(super) const KEY_HEX_BYTES: usize = KEY_BYTES * 2;
pub(super) const MIN_MTU: u32 = 576;
pub(super) const MAX_MTU: u32 = 9000;
pub(super) const MAX_STUN_SERVERS: usize = 8;
pub(super) const STUN_PORT: u16 = 3478;
pub(super) const ADDRESS_NETWORK: u8 = 100;
pub(super) const ADDRESS_PREFIX: u8 = 64;
pub(super) const ADDRESS_HOST_MASK: u8 = 63;
pub(super) const PRIVATE_KEY_LOW_MASK: u8 = 248;
pub(super) const PRIVATE_KEY_HIGH_MASK: u8 = 127;
pub(super) const PRIVATE_KEY_HIGH_BIT: u8 = 64;
pub(super) const INTERFACE_ID_CHARS: usize = 12;
// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
#[cfg(target_os = "linux")]
pub(super) const PROCESS_SELF: &str = "/proc/self";
#[cfg(target_os = "linux")]
pub(super) const NAMESPACE_DESCRIPTOR: (&str, &str) = ("/proc/", "/fd/");
#[cfg(windows)]
pub(super) const IPV4_BITS: u8 = 32;
// 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시 홀펀칭해 고성능
// VPN 을 뚫어 사용하라고 했다."
#[cfg(windows)]
pub(super) const FIREWALL_RULE: &str = "Data Pond VPN";

// 교시: "VPN 장치 아이콘에도 드라이브와 같은 조치를 한다."
#[cfg(windows)]
pub(super) const ICON_DIRECTORY: &str = "data-pond-vpn";
#[cfg(windows)]
pub(super) const ICON_EXTENSION: &str = "ico";
#[cfg(windows)]
pub(super) const DEVICE_PREFIX: &str = r"SWD\WireGuard";
#[cfg(windows)]
pub(super) const ICON_INF_EXTENSION: &str = "inf";
#[cfg(windows)]
pub(super) const ICON_INF_SECTION: &str = "IconInstall";
#[cfg(windows)]
pub(super) const ICON_INF_HEADER: &str = concat!(
    "\u{feff}[Version]\r\n",
    "Signature=\"$Windows NT$\"\r\n",
    "[IconInstall]\r\n",
    "AddProperty=IconProperties\r\n",
    "[IconProperties]\r\n",
    "DeviceIcon,,,,\"",
);
#[cfg(windows)]
pub(super) const ICON_INF_END: &str = "\"\r\n";
