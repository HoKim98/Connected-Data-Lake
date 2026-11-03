// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다.
// 서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
#[cfg(not(target_os = "linux"))]
use core::time::Duration;

#[cfg(windows)]
pub(crate) const UNMOUNT: &str = "unmount";
#[cfg(windows)]
pub(super) const UNMOUNTED: &str = "unmounted";
#[cfg(any(target_os = "linux", windows))]
pub(super) const MOUNTED: &str = "mounted";
#[cfg(any(target_os = "linux", windows))]
pub(super) const MOUNTED_FILESYSTEM: &str = "wasm-direct-fs";
pub(super) const PART: usize = 1 << 20;
pub(super) const ENCODED_PART: usize = PART.div_ceil(3) * 4;
pub(super) const PAGE_ENTRIES: usize = 1000;
pub(super) const METADATA_BATCH: usize = 30;
pub(super) const MAX_PATH: usize = 16_384;
pub(super) const METADATA_KEY: usize = 128;
pub(super) const METADATA_VALUE: usize = 4096;
pub(super) const METADATA_FIELDS: usize = 64;
pub(super) const ARCHIVE_ENTRIES: usize = 100_000;
pub(super) const ARCHIVE_HEADER_BYTES: usize = 512;
pub(super) const ARCHIVE_CHECKSUM: core::ops::Range<usize> = 148..156;
pub(super) const ARCHIVE_OCTAL_ZERO: u8 = b'0';
pub(super) const ARCHIVE_OCTAL_LAST: u8 = b'7';
pub(super) const ARCHIVE_OCTAL_BITS: usize = 3;
pub(super) const ARCHIVE_CHECKSUM_PAD: u8 = b' ';
#[cfg(not(target_os = "linux"))]
pub(super) const ARCHIVE_TIMEOUT: Duration = Duration::from_secs(1800);
pub(super) const CLIPBOARD_ENTRIES: usize = 256;
pub(super) const TRANSFER_SECONDS: i64 = 86400;
pub(super) const PRIVATE_DIRECTORY: u32 = 0o700;
pub(super) const DIRECTORY: u32 = 0o755;
#[cfg(not(windows))]
pub(super) const TRANSFER_DIRECTORY: &str = "transfers";
#[cfg(windows)]
pub(super) const TRANSFER_PREFIX: &str = "DataPond-Transfer-";
pub(super) const TRANSFER_CONTENTS: &str = "contents";
#[cfg(windows)]
pub(super) const CLIPBOARD_PREFIX: &str = "DataPond-Clipboard-";
#[cfg(windows)]
pub(super) const FILETIME_MILLISECOND: u64 = 10_000;
#[cfg(windows)]
pub(super) const FILETIME_EPOCH: u64 = 11_644_473_600_000;
#[cfg(windows)]
pub(super) const DIRECTORY_PATTERN: [u16; 3] = [92, 42, 0];
