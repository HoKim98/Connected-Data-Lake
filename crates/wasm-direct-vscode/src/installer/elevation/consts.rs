use core::time::Duration;

// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub const RUN_AS: &[u16] = &[114, 117, 110, 97, 115, 0];
pub const POLL: Duration = Duration::from_millis(16);
pub const PACKAGE: &str = "--package";
pub const DEFER: &str = " --defer-registration";
