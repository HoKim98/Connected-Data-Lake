// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const RUNNING: i32 = -1;
pub(super) const TIMED_OUT: i32 = -2;
pub(super) const PIPE_BYTES: i32 = 65_536;
pub(super) const READ_BYTES: u64 = 65_536;
// 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며"
// A child opens an output pipe write end by its descriptor name.
pub(super) const DESCRIPTOR: &str = cfg_select! {
    target_os = "linux" => "/proc/self/fd/",
    _ => "/dev/fd/",
};
