// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다.
// 서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
use core::time::Duration;

pub(super) const LIBRARY: &str = "winspd-x64.dll";
pub(super) const SYMBOL_CREATE: &[u8] = b"SpdStorageUnitCreate\0";
pub(super) const SYMBOL_START: &[u8] = b"SpdStorageUnitStartDispatcher\0";
pub(super) const SYMBOL_SHUTDOWN: &[u8] = b"SpdStorageUnitShutdown\0";
pub(super) const SYMBOL_WAIT: &[u8] = b"SpdStorageUnitWaitDispatcher\0";
pub(super) const SYMBOL_DELETE: &[u8] = b"SpdStorageUnitDelete\0";
pub(super) const PARAMETERS_BYTES: usize = 128;
pub(super) const STATUS_BYTES: usize = 32;
pub(super) const CONTROL_BYTES: usize = 4096;
pub(super) const VOLUME_NAME_UNITS: usize = 1024;
pub(super) const ENUMERATION_ATTEMPTS: usize = 200;
pub(super) const ENUMERATION_INTERVAL: Duration = Duration::from_millis(25);
pub(super) const DISPATCHERS: u32 = 1;
pub(super) const CACHE_SUPPORTED: u32 = 1 << 1;
pub(super) const PRODUCT: [u8; 16] = *b"NVMe WebSocket  ";
pub(super) const REVISION: [u8; 4] = *b"0001";
pub(super) const CHECK_CONDITION: u8 = 2;
pub(super) const HARDWARE_ERROR: u8 = 4;
pub(super) const INTERNAL_TARGET_FAILURE: u8 = 0x44;
