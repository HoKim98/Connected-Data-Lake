// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub const CONFIGURATION: &str = "https://console.mobilex.kr/api/config";
pub const CONTROLLER_ORIGINS: &str = "controllerOrigins";
pub const CONTROLLER: &str = "controller";
pub const CLIENT: &str = "data-pond-vscode";
pub const JSON: &str = "application/json";
pub const FORM: &str = "application/x-www-form-urlencoded";
pub const GET: &str = "GET";
pub const POST: &str = "POST";
pub const OK: u16 = 200;
pub const SUCCESS_END: u16 = 300;
pub const INFO: &str = "/v1/info";
pub const QUEUE: i32 = 1;
pub const STREAM_QUEUE: i32 = 16;
pub const INPUT_INTERVAL: core::time::Duration =
    core::time::Duration::from_millis(16);
pub const LISTEN: core::net::SocketAddr = core::net::SocketAddr::V4(
    core::net::SocketAddrV4::new(core::net::Ipv4Addr::LOCALHOST, 0),
);
pub const CALLBACK_ORIGIN: &str = "http://127.0.0.1";
pub const CALLBACK_PATH: &str = "/callback";
pub const CALLBACK_PATTERN: &str = "^/callback$";
pub const CALLBACK_TEXT: &[u8] = b"You are signed in. Return to VS Code.";
pub const AUTH_PATH: &str = "/protocol/openid-connect/auth";
pub const TOKEN_PATH: &str = "/protocol/openid-connect/token";
pub const RANDOM_BYTES: usize = 32;
pub const PKCE_BYTES: usize = 64;
