// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다.
// 서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub(super) const HOST: &str = "Host";
pub(super) const INFO: &str = "/v1/info";
pub(super) const OK: u16 = 200;
pub(super) const WINDOW_CLASS: windows_sys::core::PCWSTR =
    windows_sys::core::w!("DataPond.NotificationArea");
