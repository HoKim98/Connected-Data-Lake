// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다.
// 서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub(super) const NAME_UNITS: usize = 512;
pub(super) const MAX_NAME_UNITS: usize = 32768;
pub(super) const REPARSE_BYTES: usize = 16_384;
pub(super) const MAX_LINKS: usize = 40;
pub(super) const DRIVE_BYTES: usize = 2;
pub(super) const MOUNT_POINT: u32 = 0xa0000003;
pub(super) const SYMBOLIC_LINK: u32 = 0xa000000c;
pub(super) const TAG_BYTES: usize = 4;
pub(super) const HEADER_BYTES: usize = 8;
pub(super) const DATA_LENGTH: usize = 4;
pub(super) const NAME_OFFSET: usize = 8;
pub(super) const NAME_LENGTH: usize = 10;
pub(super) const MOUNT_NAME_DATA: usize = 16;
pub(super) const SYMBOLIC_NAME_DATA: usize = 20;
pub(super) const FLAGS_OFFSET: usize = 16;
pub(super) const RELATIVE: u32 = 1;
pub(super) const UTF16_BYTES: usize = 2;
