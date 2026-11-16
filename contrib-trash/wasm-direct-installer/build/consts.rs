// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub const TARGET_ENV: &str = "CARGO_CFG_TARGET_ENV";
pub const MSVC: &str = "msvc";
pub const ICON_ENV: &str = "WASM_DIRECT_WINDOWS_ICON";
pub const ICON_REQUIRED: &str = "Set WASM_DIRECT_WINDOWS_ICON to the resource from hack/controller/icon-windows.sh";
// 교시: "winget 설치를 관리자 권한에서 실시한다."
// 교시: "가능하면 관리자 권한 승인 창을 띄우는 일이 없거나
// 최소화되도록 하라."
// WinGet's elevated token covers extraction, package deployment and launch.
pub const LINK_ARGUMENTS: &[&str] = &[
    "/MANIFEST:EMBED",
    "/MANIFESTUAC:level='requireAdministrator' uiAccess='false'",
];
