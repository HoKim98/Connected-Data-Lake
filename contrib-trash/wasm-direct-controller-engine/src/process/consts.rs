// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const RUNNING: i32 = -1;
pub const FAILED: i32 = -3;
pub(super) const PIPE_BYTES: i32 = 65_536;
pub(super) const READ_BYTES: u64 = 8192;
pub(super) const RETAIN_BYTES: usize = 65_535;
pub(super) const NAME_WORDS: usize = 1024;
pub(super) const PIPE_PREFIX: &str = "\\\\.\\pipe";
pub(super) const NATIVE_PIPE_PREFIX: &str = "\\Device\\NamedPipe\\";
pub(super) const OBJECT_NAME: i32 = 1;
pub(super) const CONNECT_MILLIS: u64 = 1;
pub(super) const OWNER_TAG: u64 = 1 << 63;
pub(super) const COMMANDS: i32 = 8;
pub(super) const REPLIES: i32 = 1;
pub(super) const COMPLETION_END_BYTES: u64 = 1;
pub(super) const STATUS: u32 = 0;
pub(super) const TERMINATE: u32 = 1;
pub(super) const RELEASE: u32 = 2;
