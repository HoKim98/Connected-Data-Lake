// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다.
// 서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
use windows_sys::core::GUID;

pub(super) const PATH_UNITS: usize = 32768;
pub(super) const REPOSITORY_KEY: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Appx";
pub(super) const REPOSITORY_VALUE: &str = "PackageRepositoryRoot";
pub(super) const FAMILIES: &str = "Families/ApplicationData";
pub(super) const MACHINE: &str = "Machine";
pub(super) const TEMPLATE: &str = "configuration.json";
pub(super) const MULTITHREADED: u32 = 1;
pub(super) const INSPECTABLE_METHODS: usize = 3;
pub(super) const STORAGE_ITEM_METHODS_BEFORE_PATH: usize = 6;
pub(super) const APPLICATION_DATA_MANAGER: &str =
    "Windows.Management.Core.ApplicationDataManager";
pub(super) const MANAGER_IID: GUID =
    GUID::from_u128(0x1e1862e3_698e_49a1_9752_dee94925b9b3);
pub(super) const APPLICATION_DATA_IID: GUID =
    GUID::from_u128(0x9e65cd69_0ba3_4e32_be29_b02de6607638);
pub(super) const STORAGE_ITEM_IID: GUID =
    GUID::from_u128(0x4207a996_ca2f_42f7_bde8_8b10457a7f30);
