// 교시: "서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub(super) const REQUESTS: i32 = 32;
pub(super) const REPLIES: i32 = 1;
pub(super) const RUNNING: i32 = -1;
pub(super) const UNMOUNTED: &str = "unmounted";
#[cfg(windows)]
pub(super) const CONNECTIONS_FILE: &str = "connections.json";
pub(super) const DRIVER_STOPPED: &str =
    "filesystem driver stopped; unmount this volume";
