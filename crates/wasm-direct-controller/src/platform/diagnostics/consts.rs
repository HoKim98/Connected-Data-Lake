// 교시: "최대 로그 파일 수인 5개 등 일체 설정값은 사용자가 JSON 단일
// 파일에서 수정가능하다."
pub(super) const FILES: usize = 5;
pub(super) const BYTES: usize = 65_535;
pub(super) const BYTE_CEILING: usize = 1 << 20;
pub(super) const DIRECTORY: &str = "logs";
pub(super) const RECORD_BYTES: usize = 4096;
pub(super) const COMMANDS: i32 = 32;
pub(super) const REPLIES: i32 = 1;
pub(super) const PREFIX: &str = "controller-";
pub(super) const SUFFIX: &str = ".log";
pub(super) const STAMP_DIGITS: usize = 20;
pub(super) const TOKEN_BYTES: usize = 16;
pub(super) const TOKEN_DIGITS: usize = TOKEN_BYTES * 2;
pub(crate) const PATH: &str = "/v1/diagnostics";
