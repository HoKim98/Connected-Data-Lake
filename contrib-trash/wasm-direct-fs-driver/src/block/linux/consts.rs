// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const DEPTH: u16 = 16;
pub(super) const COMMAND_BYTES: usize = 24;
pub(super) const QUEUE_BYTES: usize = 4096 * COMMAND_BYTES;
pub(super) const CONTROL: &str = "/dev/ublk-control";
pub(super) const CONTROL_DEVICE: &str = "/sys/class/misc/ublk-control/dev";
pub(super) const CHARACTER_DEVICES: &str = "/sys/class/ublk-char";
pub(super) const BLOCK_DEVICES: &str = "/sys/class/block";
pub(super) const CHARACTER_MODE: libc::mode_t = libc::S_IFCHR | 0o600;
pub(super) const BLOCK_MODE: libc::mode_t = libc::S_IFBLK | 0o600;
pub(super) const KERNEL: &str = "/proc/sys/kernel/osrelease";
pub(super) const MODULES: &str = "/lib/modules";
pub(super) const MODULE_NAME: &str = "ublk_drv.ko";
pub(super) const COMPRESSED_MODULE: libc::c_uint = 4;
pub(super) const FILESYSTEMS: &str = "/proc/filesystems";
pub(super) const READ_BYTES: u64 = 65_536;
