// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다.
// 서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub const NAME: &str = "wasm-direct-controller";
// 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그
// 파일밖에 없어야 한다. JSON 설정 파일은 4KiB 를 초과할 수 없다."
pub const CONFIG: &str = "config.json";
pub const CONFIG_BYTES: usize = 4 * 1024;
pub const CONFIG_UPDATE_INTERVAL: &str = "updateIntervalSeconds";
pub const CONFIG_LOGGING: &str = "logging";
// 교시: "해당 UUID 는 당연히 머신별 고유값이어야 한다."
pub const CONTROLLER_IDENTITY_KIND: &str = "wasm-direct/controller/";
#[cfg(windows)]
pub const CONFIG_MANIFEST: &str = "manifest.json";
pub const STATE_MACOS: &str = "Library/Application Support";
pub const STATE_UNIX: &str = ".local/state";
pub const DATA: &str = "data";
#[cfg(not(windows))]
pub const PROC: &str = "proc";
pub const LISTEN_PORT: u16 = 17832;
pub const LISTEN_BACKLOG: i32 = 128;
pub const RESCAN_SECONDS: u64 = 60;
// 교시: "물론 지금은 모든 기능의 구현과 최적화를 마치지 않았으므로, 30초
// 단위로 버전을 확인하게 하는 등 빠른 무중단 롤아웃 환경을 구축할 수 있다."
pub const UPDATE_SECONDS: u64 = 30;
pub const ENV_UPDATE_SECONDS: &str = "WASM_DIRECT_CONTROLLER_UPDATE_SECONDS";
pub const TOOL_POLL_MILLISECONDS: u64 = 25;
// 교시: "아무런 서브시스템 feature 도 활성화하지 않으면, 컨트롤러는
// 아무것도 하지 않고 무한히 대기만 하는 상태가 된다."
pub const IDLE_REQUESTS: i32 = 1;
pub(crate) const TASK_COMPLETIONS: i32 = 1;
pub(crate) const TASK_COMPLETION_END_BYTES: u64 = 1;
// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
#[cfg(target_os = "macos")]
pub(crate) const TIMER_QUEUE_EMPTY: i32 = -1;
#[cfg(target_os = "macos")]
pub(crate) const TIMER_QUEUE_OPENING: i32 = -2;
#[cfg(target_os = "macos")]
pub(crate) const TIMER_REQUESTS: i32 = 16;
#[cfg(target_os = "macos")]
pub(crate) const TIMER_SLEEPS: i32 = 1;
// 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
#[cfg(target_os = "macos")]
pub(crate) const TIMER_SLICE_MILLISECONDS: u64 = 10;
#[cfg(target_os = "macos")]
pub(crate) const TIMER_THREADS: usize = 1;
#[cfg(windows)]
pub(crate) const REQUEST_WAIT_SECONDS: u64 = 1;
// 교시: "트레이 메뉴는 \"Open\" (콘솔 열기), \"About\", \"Stop\" 을
// 순서대로 두어야 한다."
#[cfg(any(all(feature = "host", unix), windows))]
pub(crate) const STOP_SECONDS: u64 = 30;
#[cfg(any(all(feature = "host", unix), windows))]
pub(crate) const STOP_EXIT_CODE: u32 = 0;
// 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로 컨트롤러를
// 무중단 배포하라."
#[cfg(all(feature = "host", target_os = "linux"))]
pub(crate) const RELEASE_STOP_EXIT_CODE: u32 = 1;
// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
// 않게 하는 것을 포함한다."
#[cfg(all(
    any(windows, target_os = "linux", target_os = "macos"),
    feature = "lifecycle",
    feature = "vpn",
    feature = "relay"
))]
pub(crate) const HANDOFF_RETRY_SECONDS: u64 = 5;
#[cfg(all(
    any(windows, target_os = "linux", target_os = "macos"),
    feature = "lifecycle",
    feature = "vpn",
    feature = "relay"
))]
pub(crate) const HANDOFF_ROUNDS: usize = 24;
pub const ENV_CONFIG: &str = "WASM_DIRECT_CONTROLLER_CONFIG";
pub const ENV_STATE: &str = "WASM_DIRECT_CONTROLLER_STATE";
pub const ENV_LISTEN: &str = "WASM_DIRECT_CONTROLLER_LISTEN";
pub const ENV_SUBSYSTEMS: &str = "WASM_DIRECT_CONTROLLER_SUBSYSTEMS";
pub const ENV_TOKEN: &str = "WASM_DIRECT_TOKEN";
// 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로 컨트롤러를
// 무중단 배포하라."
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub const ENV_ADOPT: &str = "WASM_DIRECT_CONTROLLER_ADOPT";
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(crate) const ARGUMENT_SUBSYSTEMS: &str = "--subsystem";
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(crate) const ARGUMENT_ADOPT: &str = "--adopt";
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) const ARGUMENT_CONFIG: &str = "--config";
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) const ARGUMENT_STATE: &str = "--state";
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(crate) const COMMAND_DAEMON: &str = "daemon";
#[cfg(all(target_os = "linux", feature = "lifecycle"))]
pub(crate) const NOTIFY_MAIN_PROCESS: &str = "MAINPID=";
#[cfg(all(target_os = "linux", feature = "lifecycle"))]
pub(crate) const PROCESS_CHILDREN: (&str, &str) =
    ("/proc/self/task/", "/children");
#[cfg(all(target_os = "linux", feature = "lifecycle"))]
pub(crate) const PROCESS_EXECUTABLE: (&str, &str) = ("/proc/", "/exe");
// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
#[cfg(all(
    target_os = "linux",
    feature = "lifecycle",
    feature = "filesystem",
    feature = "vpn"
))]
pub(crate) const PROCESS_DESCRIPTORS: (&str, &str) = ("/proc/", "/fd/");
#[cfg(all(
    target_os = "linux",
    feature = "lifecycle",
    feature = "filesystem",
    feature = "vpn"
))]
pub(crate) const HOLD_ROUNDS: usize = 200;
#[cfg(all(
    target_os = "linux",
    feature = "lifecycle",
    feature = "filesystem",
    feature = "vpn"
))]
pub(crate) const HOLD_INTERVAL_MILLISECONDS: u64 = 25;
// 교시: "Windows 에서 컨트롤러는 Program Files/wasm-direct/Data Pond 에
// 설치된다."
pub const STATE_WINDOWS: &str = r"wasm-direct\Data Pond";
pub const ENV_HOME: &str = "HOME";
pub const ENV_STATE_HOME: &str = "XDG_STATE_HOME";
pub const ENV_CONFIG_HOME: &str = "XDG_CONFIG_HOME";
pub const ENV_PATH: &str = "PATH";
#[cfg(windows)]
pub const ENV_TEMP: &str = "TEMP";
pub const ENV_SESSION: &str = "SESSIONNAME";
pub const ENV_DISPLAY: &str = "DISPLAY";
#[cfg(target_os = "linux")]
pub const ENV_XAUTHORITY: &str = "XAUTHORITY";
#[cfg(target_os = "linux")]
pub const ENV_NOTIFY_SOCKET: &str = "NOTIFY_SOCKET";
pub const ENV_WAYLAND_DISPLAY: &str = "WAYLAND_DISPLAY";
pub const ENV_SSH_CONNECTION: &str = "SSH_CONNECTION";
pub const ENV_PROGRAM_FILES: &str = "ProgramFiles";
pub const ENV_PROGRAM_FILES_X86: &str = "ProgramFiles(x86)";
pub const ENV_GSTREAMER_ROOT: &str = "GSTREAMER_1_0_ROOT_MSVC_X86_64";
pub const ENV_GSTREAMER_ROOT_X86: &str = "GSTREAMER_1_0_ROOT_MSVC_X86";
