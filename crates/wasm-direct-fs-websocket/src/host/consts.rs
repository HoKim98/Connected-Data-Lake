// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다.
// 서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub(super) const REPLY_DEPTH: i32 = 1;
pub(super) const REQUEST_DEPTH: i32 = 64;
pub(super) const ROUTER_THREADS: usize = 1;
pub(super) const MAX_QUEUES: usize = 64;
pub(super) const MAX_URL: usize = 4096;
pub(super) const MAX_AUTHENTICATION: usize = 32768;
// 교시: "운영체제가 다르다고 상호통신이 안 되는 경우는 없어야 한다."
// Every queue connects within the exporter's 30 s attach window, so an
// emulated or busy peer that answers inside that window carries the session.
pub(super) const CONNECT_MILLIS: u64 = 30_000;
// 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
pub(super) const RECONNECT_MILLIS: u64 = 100;
// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
#[cfg(target_os = "macos")]
pub(super) const TIMER_QUEUE_EMPTY: i32 = -1;
#[cfg(target_os = "macos")]
pub(super) const TIMER_QUEUE_OPENING: i32 = -2;
#[cfg(target_os = "macos")]
pub(super) const TIMER_REPLIES: i32 = 1;
#[cfg(target_os = "macos")]
pub(super) const TIMER_REPLY_END_BYTES: u64 = 1;
#[cfg(target_os = "macos")]
pub(super) const TIMER_REQUESTS: i32 = 16;
#[cfg(target_os = "macos")]
pub(super) const TIMER_SLICE_MILLISECONDS: u64 = 10;
#[cfg(target_os = "macos")]
pub(super) const TIMER_THREADS: usize = 1;
// 교시: "오직 로컬 컨트롤러 제어만 가능하다."
pub(super) const ORIGIN: &str = "Origin";
