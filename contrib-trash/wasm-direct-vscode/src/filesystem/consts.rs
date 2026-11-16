// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub const SESSION: &str = "/v1/files/sessions";
pub const POST: &str = "POST";
pub const JSON: &str = "application/json";
pub const QUEUE: u16 = 1;
pub const DEPTH: u16 = 16;
pub const BYTES: u32 = 8 * 1024 * 1024;
pub const REQUESTS: i32 = 64;
pub const REPLIES: i32 = 1;
// 교시: "당연히 브라우저에서 '마운트'를 누르고 읽기/쓰기가 잘 작동되는지
// 검증해야 하며"
pub const CREATE_MODE: u32 = 0o644;
