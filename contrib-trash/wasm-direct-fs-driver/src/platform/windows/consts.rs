// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다.
// 서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
use core::time::Duration;

pub(super) const REPLY_DEPTH: i32 = 1;
pub(super) const REQUEST_DEPTH: i32 = 64;
// 교시: "당연히 브라우저에서 '마운트'를 누르고 읽기/쓰기가 잘 작동되는지
// 검증해야 하며"
// A file created from a Windows drive opens for every reader of its serving
// machine.
pub(super) const CREATE_MODE: u32 = 0o644;
pub(super) const OWNER_THREADS: usize = 1;
pub(super) const FIRST_FILE: u64 = 1;
pub(super) const FILE_INCREMENT: u64 = 1;
pub(super) const ERROR_OUTPUT: i32 = 2;
pub(super) const SECTOR_SIZE: u16 = 512;
pub(super) const ALLOCATION_SECTORS: u16 = 8;
pub(super) const ALLOCATION_SIZE: u64 = 4096;
pub(super) const MAX_COMPONENT: u16 = 255;
pub(super) const DIRECTORY_NAME: usize = 255;
pub(super) const FILE_DIRECTORY: u32 = 1;
pub(super) const CLEANUP_DELETE: u32 = 1;
pub(super) const FILETIME_MILLISECOND: u64 = 10_000;
pub(super) const FILETIME_EPOCH: u64 = 116_444_736_000_000_000;
pub(super) const REGISTRY_PATH_UNITS: usize = 32768;
pub(super) const RUNTIME_KEYS: [&str; 2] =
    [r"SOFTWARE\WOW6432Node\WinFsp", r"SOFTWARE\WinFsp"];
pub(super) const RUNTIME_DIRECTORY: &str = "InstallDir";
cfg_select! {
    target_arch = "aarch64" => {
        pub(super) const RUNTIME_LIBRARY: &str = r"\bin\winfsp-a64.dll";
    }
    _ => {
        pub(super) const RUNTIME_LIBRARY: &str = r"\bin\winfsp-x64.dll";
    }
}
pub(super) const FILESYSTEM_NAME: &str = "wasm-direct-fs";
pub(super) const CONTROL_INTERVAL: Duration = Duration::from_secs(1);

// 교시: "모든 wasm-direct-fs 는 콘솔에서든 탐색기에서든 명령어로든
// 언마운트가능한 상태로 하라. 즉, 이동식 장치와 같은 상태여야 한다."
pub(super) const EJECT_CONTROL: u32 = (0x8000 << 16) | (0x800 << 2);
pub(super) const EJECT_BYTES: usize = 1;
// 교시: "탐색기에서 꺼내기 작동 되지도 않네?"
// 교시: "Windows 에서는 D: 와 같이 드라이브로"
// The signed-in user's class hive carries the verb at every token level.
pub(super) const EJECT_KEY: &str =
    r"Software\Classes\Drive\shell\wasm-direct-fs";
// 교시: "영어 사용을 원칙으로 한다."
pub(super) const EJECT_LABEL: &str = "Eject";
// 교시: "탐색기에서 꺼내기 작동 되지도 않네?"
// File Explorer starts the package execution alias, which carries the
// package identity across package versions.
pub(super) const EJECT_COMMAND: &str = r#""%LOCALAPPDATA%\Microsoft\WindowsApps\wasm-direct-fs-driver.exe" --unmount"#;

// 교시: "동일한 좌측 위 공간에 Data Pond 를 동일한 가로 길이에
// center 기준 정렬된 우아한 위치로 배치한 심볼을 만드는 식이다."
pub(super) const ICON_FILE: &str = "data-pond.ico";
// 교시: "탐색기에서 꺼내기 작동 되지도 않네?"
// 교시: "마운트 시 드라이브 심볼 "D:" 등은 내 입장에서 편리하게 사용할 수
// 있는 형태를 의미한다."
// The signed-in user's Explorer drive icons accept the startup task token.
pub(super) const ICON_KEY: &str =
    r"Software\Classes\Applications\Explorer.exe\Drives";
pub(super) const ICON_VALUE: &str = "DefaultIcon";
