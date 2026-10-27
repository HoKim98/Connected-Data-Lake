// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub const FOOTER_BYTES: usize = 32;
pub const LENGTH_BYTES: usize = 16;
pub const MAGIC: &[u8] = b"DataPondPackage!";
pub const TEMP_ENV: &str = "TEMP";
pub const TEMP_PREFIX: &str = "data-pond-install-";
pub const PACKAGE: &str = "controller.msix";
pub const TEMP_MODE: u32 = 0o700;
pub const RANDOM_BYTES: usize = 16;
pub const EXECUTABLE: &str = "wasm-direct-controller.exe";
pub const ARGUMENTS: [&str; 3] = [
    "--subsystem",
    "lifecycle,inventory,filesystem,desktop,vpn,relay",
    "daemon",
];
