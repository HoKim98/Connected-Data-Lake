// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const BINARIES: [&str; 2] =
    ["wasm-direct-fs-driver", "wasm-direct-nvme-driver"];
pub(super) const EMBED_MANIFEST: &str = "/MANIFEST:EMBED";
pub(super) const ENV_MANIFEST_DIR: &str = "CARGO_MANIFEST_DIR";
pub(super) const ENV_TARGET_ENV: &str = "CARGO_CFG_TARGET_ENV";
pub(super) const ENV_TARGET_OS: &str = "CARGO_CFG_TARGET_OS";
pub(super) const ENV_WINDOWS_ICON: &str = "WASM_DIRECT_WINDOWS_ICON";
pub(super) const ICON_REQUIRED: &str = "Set WASM_DIRECT_WINDOWS_ICON to the resource from hack/controller/icon-windows.sh";
pub(super) const MANIFEST: &str = "assets/windows.manifest";
pub(super) const MSVC: &str = "msvc";
pub(super) const WINDOWS: &str = "windows";
