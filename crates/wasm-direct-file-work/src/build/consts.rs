// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다.
// 서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub(super) const MEMORY_BYTES: u64 = 1 << 27;
pub(super) const STACK_BYTES: u64 = 1 << 22;
pub(super) const HEAP_END: u64 = MEMORY_BYTES - STACK_BYTES;
pub(super) const CODE_BYTES: usize = 1 << 26;
pub(super) const MODULE_BYTES: usize = 1 << 27;
pub(super) const STEPS_PER_RECORD: usize = 1 << 20;
pub(super) const IO_BYTES: usize = 1 << 16;
pub(super) const FILE_MODE: libc::mode_t = 0o644;
pub(super) const COMMAND: &str = "file-work-wasm";
pub(super) const INPUT_ARG: &str = "input";
pub(super) const OUTPUT_ARG: &str = "output";
pub(super) const INPUT_ENV: &str = "FILE_WORK_POLY";
pub(super) const OUTPUT_ENV: &str = "FILE_WORK_WASM";
