// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const CLASS: windows_sys::core::PCWSTR =
    windows_sys::core::w!("DataPond.NotificationArea");
pub(super) const OBJECT_NAME_UNITS: usize = 256;
pub(super) const RESIDENT: &str = "wasm-direct-controller.exe";
pub(super) const PROCESS_SNAPSHOT: u32 = 2;
pub(super) const PROCESS_NAME_UNITS: usize = 260;
// 교시: "컨트롤러가 죽어있는 등 무중단 배포가 불가능한 경우에만
// 수동 업데이트를 허가한다."
pub(super) const FAMILY_NAME_UNITS: usize = 128;
pub(super) const MEMBER_ACCESS:
    windows_sys::Win32::System::Threading::PROCESS_ACCESS_RIGHTS =
    windows_sys::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION
        | windows_sys::Win32::System::Threading::PROCESS_TERMINATE
        | windows_sys::Win32::System::Threading::PROCESS_SYNCHRONIZE;
