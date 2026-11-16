//! The release owner uses one command SQ and one reply CQ per caller.

// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다.
// 서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub(super) const COMMANDS: i32 = 32;
pub(super) const REPLIES: i32 = 1;
pub(super) const GENERATIONS: i32 = 1;
pub(super) const KIND: &str = "wasm-direct-controller-engine";
pub(super) const RETIRE_MILLISECONDS: u64 = 100;
// 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기"
#[cfg(windows)]
pub(super) const WORKERS: usize = 1;

// 교시: "운영체제의 경우, x86_64, aarch64(Mac M1+ 포함) 의 두 주요
// 아키텍처를 반드시 지원한다."
#[cfg(windows)]
pub(super) const PACKAGE_MANIFEST: &str = cfg_select! {
    target_arch = "aarch64" => "controller-windows-aarch64.json",
    _ => "controller-windows.json",
};
// 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
#[cfg(windows)]
pub(super) const PACKAGE_MANIFEST_MS: u64 = 10_000;
#[cfg(windows)]
pub(super) const PACKAGE_DOWNLOAD: &str = "update.msix";
#[cfg(windows)]
pub(super) const PACKAGE_TEMP_PREFIX: &str = "data-pond-update-";
#[cfg(windows)]
pub(super) const PACKAGE_TEMP_ID_BYTES: usize = 16;
#[cfg(windows)]
pub(super) const PACKAGE_TEMP_MODE: u32 = 0o700;
#[cfg(windows)]
pub(super) const ENGINE_LIBRARY: &str = "wasm-direct-controller-engine.dll";
// 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로 컨트롤러를
// 무중단 배포하라."
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(super) const RESIDENT: &str = "wasm-direct-controller";
#[cfg(windows)]
pub(super) const RESIDENT_EXECUTABLE: &str = "wasm-direct-controller.exe";
// 교시: "사용자 입장에서 그 어떠한 창도 띄우지 않아야 한다."
#[cfg(windows)]
pub(super) const FIREWALL_RULE: &str = "Data Pond";
