// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다.
// 서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub(super) const FILES: usize = 5;
pub(super) const BYTES: usize = 65_535;
pub(super) const BYTE_CEILING: usize = 1 << 20;
pub(super) const DIRECTORY: &str = "logs";
pub(super) const DIRECTORY_MODE: u32 = 0o700;
pub(super) const RECORD_BYTES: usize = 4096;
pub(super) const PADDING_BYTES: usize = 1024;
pub(super) const PADDING_BYTE: u8 = b' ';
pub(super) const CONTROL_CHARACTER: char = ' ';
pub(super) const RECORD_END: char = '\n';
pub(super) const LABEL_WARN: &str = "WARN";
pub(super) const LABEL_ERROR: &str = "ERROR";
pub(super) const COMMANDS: i32 = 32;
pub(super) const REPLIES: i32 = 1;
pub(super) const PREFIX: &str = "controller-";
pub(super) const SUFFIX: &str = ".log";
pub(super) const STAMP_DIGITS: usize = 20;
pub(super) const TOKEN_BYTES: usize = 16;
pub(super) const TOKEN_DIGITS: usize = TOKEN_BYTES * 2;
pub(super) const HTTP_COMPLETE: u16 = 204;
pub(super) const HEADER_HOST: &str = "Host";
pub(super) const HEADER_CONTENT_TYPE: &str = "Content-Type";
pub(super) const CONTENT_TYPE: &str = "application/json";
pub(crate) const PATH: &str = "/v1/diagnostics";
