use core::time::Duration;

// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다.
// 서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub(super) const DIRECTORY_PERMISSIONS: u32 = 0o755;
pub(super) const CACHE_PERMISSIONS: u32 = 0o700;
pub(super) const DRIVE_LENGTH: usize = 2;
pub(super) const RUNNING: i32 = -1;
pub(super) const POLLS: usize = 100;
// 교시: "당연히 브라우저에서 '마운트'를 누르고 읽기/쓰기가 잘 작동되는지
// 검증해야 하며"
// The driver connects every queue before the volume appears and ends at its
// own 30 s queue connect deadline, so the appearance window spans that
// deadline and the native mount after it.
pub(super) const APPEARANCE_POLLS: usize = 400;
pub(super) const INTERVAL: Duration = Duration::from_millis(100);
pub(super) const INSPECT_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const UNMOUNT_TIMEOUT: Duration = Duration::from_secs(30);
pub(super) const MOUNTED: &str = "mounted";
pub(super) const UNMOUNTED: &str = "unmounted";
pub(super) const STOP: &[u8] = b"stop\n";
// 교시: "오류 등 중요 진단 정보만 포함해야 한다."
#[cfg(windows)]
pub(super) const DRIVER_CAPTURE: &str = "filesystem driver";
#[cfg(target_os = "linux")]
pub(super) const DIRECTORY_IDENTITY: &str = "directory-mount";
#[cfg(target_os = "linux")]
pub(super) const MOUNT_METADATA_DIRECTORY: &str = "/run/mount";
#[cfg(target_os = "linux")]
pub(super) const MOUNT_METADATA: &str = "/run/mount/utab";
#[cfg(target_os = "linux")]
pub(super) const MOUNT_METADATA_PERMISSIONS: u32 = 0o644;
#[cfg(target_os = "linux")]
pub(super) const FUSE_KIND: &str = "fuse.wasm-direct-fs";
#[cfg(target_os = "linux")]
pub(super) const FUSE_CONNECTIONS: &str = "/sys/fs/fuse/connections";
#[cfg(target_os = "linux")]
pub(super) const FUSE_ABORT: &[u8] = b"1";
#[cfg(target_os = "linux")]
pub(super) const MINOR_BITS: u32 = 20;
#[cfg(target_os = "linux")]
pub(super) const GVFS_DAEMONS: [&str; 4] = [
    "/usr/libexec/gvfsd",
    "/usr/lib/gvfs/gvfsd",
    "/usr/lib/x86_64-linux-gnu/gvfs/gvfsd",
    "/usr/lib/aarch64-linux-gnu/gvfs/gvfsd",
];
#[cfg(target_os = "macos")]
pub(super) const MFMOUNT: [&str; 3] = [
    "/Library/Frameworks/MFMount.framework/MFMount",
    "/Library/Filesystems/macfuse.fs/Contents/Frameworks/MFMount.framework/MFMount",
    "/Library/Filesystems/macfuse.fs/Contents/Resources/MFMount.framework/MFMount",
];
#[cfg(windows)]
pub(super) const TEMPORARY_PREFIX: &str = "DataPond-Mount-";
#[cfg(not(windows))]
pub(super) const MOUNTS_DIRECTORY: &str = "runtime/mounts";
pub(super) const STOP_FILE: &str = "control.stop";
