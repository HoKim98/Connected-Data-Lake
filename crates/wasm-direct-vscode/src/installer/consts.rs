// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub const ADDRESSES: [core::net::SocketAddr; 2] = [
    core::net::SocketAddr::V4(core::net::SocketAddrV4::new(
        core::net::Ipv4Addr::LOCALHOST,
        17832,
    )),
    core::net::SocketAddr::V4(core::net::SocketAddrV4::new(
        core::net::Ipv4Addr::LOCALHOST,
        17833,
    )),
];
pub const GET: &str = "GET";
pub const INFO: &str = "/v1/info";
pub const HOST: &str = "Host";
pub const OK: u16 = 200;
pub const RELEASE: &str =
    "https://get.mobilex.kr/downloads/controller-windows.json";
pub const WINGET: &str = "https://get.mobilex.kr/downloads/wasm-direct-installer-windows-11-x86_64.winget";
pub const INSTALLER_TYPE: &str = "msix";
pub const ARCHITECTURE: &str = "x64";
pub const DOWNLOAD: &str = "wasm-direct-installer-windows-11-x86_64.msix";
pub const DIRECTORY_PREFIX: &str = "data-pond-";
pub const RANDOM_BYTES: usize = 16;
pub const DIRECTORY_MODE: u32 = 0o700;
pub const PACKAGE_BYTES: usize = 1024 * 1024 * 1024;
pub const PATH_UNITS: usize = 32768;
pub const APP: &str = "DataPond";
pub const EXPLORER: &str = "explorer.exe";
pub const SHELL: &str = "shell:AppsFolder";
pub const NULL_OUTPUT: &str = "NUL";
pub const PROCESS_RUNNING: i32 = -1;
pub const PROCESS_POLL: core::time::Duration =
    core::time::Duration::from_millis(16);
