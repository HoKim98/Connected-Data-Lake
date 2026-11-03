// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
use windows_sys::core::GUID;

pub(super) const APP_IN_USE: i32 = 0x80073d02u32 as i32;
pub(super) const MULTITHREADED: u32 = 1;
pub(super) const INSPECTABLE_METHODS: usize = 3;
pub(super) const PACKAGE_MANAGER: &str =
    "Windows.Management.Deployment.PackageManager";
pub(super) const ADD_OPTIONS: &str =
    "Windows.Management.Deployment.AddPackageOptions";
pub(super) const URI: &str = "Windows.Foundation.Uri";
pub(super) const DEPLOYMENT_MANAGER_IID: GUID =
    GUID::from_u128(0x1aa79035_cc71_4b2e_80a6_c7041d8579a7);
pub(super) const OPTIONS_IID: GUID =
    GUID::from_u128(0x05cee018_f68f_422b_95a4_66679ec77fc0);
pub(super) const URI_FACTORY_IID: GUID =
    GUID::from_u128(0x44a9796f_723e_4fdf_a218_033e75b0c084);
pub(super) const ASYNC_INFO_IID: GUID =
    GUID::from_u128(0x00000036_0000_0000_c000_000000000046);
pub(super) const ADD_OPTIONS_METHODS_BEFORE_TARGET_SHUTDOWN: usize = 15;
pub(super) const ADD_OPTIONS_METHODS_BEFORE_UNSIGNED: usize = 11;
pub(super) const ASYNC_HANDLERS: usize = 4;
pub(super) const DEPLOYMENT_POLL_MILLISECONDS: u64 = 100;
pub(super) const URI_HEX: &[u8; 16] = b"0123456789ABCDEF";
// 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기"
pub(super) const WORKERS: usize = 1;
pub(super) const REPLIES: i32 = 1;
pub(super) const COMPLETION_END_BYTES: u64 = 1;
pub(super) const RETIREMENT_MILLISECONDS: u64 = 10;
