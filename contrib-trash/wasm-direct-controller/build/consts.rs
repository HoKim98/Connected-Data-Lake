// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub const TARGET_ENV: &str = "CARGO_CFG_TARGET_ENV";
pub const MSVC: &str = "msvc";
pub const ICON_ENV: &str = "WASM_DIRECT_WINDOWS_ICON";
pub const ICON_REQUIRED: &str = "Set WASM_DIRECT_WINDOWS_ICON to the resource from hack/controller/icon-windows.sh";
// 교시: "로그 정보, JSON 설정 파일도 Microsoft 가 정의한 데이터 디렉토리에서
// 관리해야"
pub const LINK_ARGUMENTS: &[&str] = &[
    "/STACK:8388608",
    "/MANIFEST:EMBED",
    "/MANIFESTINPUT:crates/wasm-direct-controller/windows.manifest",
];
