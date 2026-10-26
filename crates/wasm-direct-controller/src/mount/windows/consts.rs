// 교시: "서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub(super) const DRIVE_BASE: u8 = b'A';
pub(super) const DRIVE_FIRST: u8 = b'D';
pub(super) const DRIVE_LAST: u8 = b'Z';
pub(super) const VOLUME_NAME_UNITS: usize = 1024;
pub(super) const REPARSE_BYTES: usize = 16_384;
pub(super) const REPARSE_TAG: u32 = 0xa0000003;
pub(super) const TAG_BYTES: usize = 4;
pub(super) const HEADER_BYTES: usize = 8;
pub(super) const DATA_LENGTH: usize = 4;
pub(super) const NAME_OFFSET: usize = 8;
pub(super) const NAME_LENGTH: usize = 10;
pub(super) const NAME_DATA: usize = 16;
pub(super) const UTF16_BYTES: usize = 2;
pub(super) const GUID_BYTES: usize = 36;
pub(super) const GUID_DASHES: [usize; 4] = [8, 13, 18, 23];
pub(super) const GUID_PREFIXES: [&str; 2] =
    [r"\device\volume{", r"\??\volume{"];
