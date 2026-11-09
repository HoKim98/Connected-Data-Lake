// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub const CONFIGURATION: &str = "https://console.mobilex.kr/api/config";
pub const CONTROLLER_ORIGINS: &str = "controllerOrigins";
pub const CONTROLLER: &str = "controller";
// 교시: "오직 로컬 컨트롤러 제어만 가능하다."
pub const CONSOLE_ORIGIN: &str = "https://console.mobilex.kr";
pub const ORIGIN: &str = "Origin";
pub const JSON: &str = "application/json";
pub const GET: &str = "GET";
pub const OK: u16 = 200;
pub const SUCCESS_END: u16 = 300;
pub const INFO: &str = "/v1/info";
pub const QUEUE: i32 = 1;
pub const STREAM_QUEUE: i32 = 16;
pub const INPUT_INTERVAL: core::time::Duration =
    core::time::Duration::from_millis(16);
